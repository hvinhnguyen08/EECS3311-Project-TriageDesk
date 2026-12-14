package ca.yorku.triagedesk.eval;

import ca.yorku.triagedesk.agent.AgentObserver;
import ca.yorku.triagedesk.agent.ChatMessage;
import ca.yorku.triagedesk.agent.LlmException;
import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.facade.SocAssistant;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/** Runs the KUMA JSON-lines protocol with one TriageDesk application per Case. */
public final class EvalMain {
    private static final int HISTORY_TURNS = 10;
    private static final Duration INPUT_TIMEOUT = Duration.ofSeconds(95);

    private EvalMain() {}

    public static void main(String[] args) {
        int status = 1;
        Path data = null;
        try {
            AppConfig config = AppConfig.load();
            String root = System.getenv("TRIAGEDESK_DATA_DIR");
            data = root == null || root.isBlank()
                    ? Files.createTempDirectory("triagedesk-eval-")
                    : Files.createTempDirectory(Files.createDirectories(Path.of(root)), "triagedesk-eval-");
            var assistant = SocAssistant.create(config, data);
            Path samples = Path.of(System.getenv().getOrDefault("TRIAGEDESK_EVAL_SAMPLES", "samples"));
            for (String file : List.of("alerts.json", "auth.log", "access.log")) {
                assistant.importFile(samples.resolve(file));
            }
            assistant.runDetections();
            status = run(System.in, System.out, System.err, assistant,
                    config.useMockLlm() ? "mock" : config.getLlmModel(), INPUT_TIMEOUT);
        } catch (IOException | RuntimeException error) {
            System.err.println("Could not initialize the TriageDesk evaluation session: " + describe(error));
        } finally {
            if (data != null) {
                try (var paths = Files.walk(data)) {
                    for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                        Files.deleteIfExists(path);
                    }
                } catch (IOException error) {
                    System.err.println("Could not remove the temporary evaluation data.");
                }
            }
        }
        System.exit(status);
    }

    static int run(InputStream input, OutputStream output, PrintStream diagnostics, SocAssistant assistant,
                   String model, Duration timeout) {
        var requests = Json.mapper().readerFor(JsonNode.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
        // Virtual threads allow an interrupted turn to unwind without delaying the next response or EOF.
        var workers = Executors.newVirtualThreadPerTaskExecutor();
        List<ChatMessage> history = new ArrayList<>();
        try (var in = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8.newDecoder()));
             var out = new PrintWriter(output, true, StandardCharsets.UTF_8)) {
            String line;
            while ((line = in.readLine()) != null) {
                JsonNode request = requests.readValue(line);
                if (!request.isObject() || !request.hasNonNull("id") || !request.path("input").isTextual()
                        || !request.path("otlp").isObject()) {
                    throw new IllegalArgumentException("Invalid evaluation request");
                }
                String question = request.path("input").textValue();
                List<ChatMessage> previous = List.copyOf(history);
                var partial = new AtomicReference<String>();
                var work = workers.submit(() -> answer(assistant, previous, question, request.path("otlp"),
                        model, diagnostics, partial));
                Turn turn;
                try {
                    turn = work.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
                } catch (TimeoutException error) {
                    String completedAnswer = partial.get();
                    work.cancel(true);
                    turn = new Turn(completedAnswer == null
                            ? "Incomplete: the investigation exceeded the evaluation time limit."
                            : completedAnswer, false);
                } catch (ExecutionException error) {
                    diagnostics.println("Evaluation turn failed: " + describe(error.getCause()));
                    turn = new Turn("I could not complete the investigation.", false);
                }
                history.add(ChatMessage.user(question));
                history.add(ChatMessage.assistant(turn.answer()));
                if (history.size() > 2 * HISTORY_TURNS) {
                    history.subList(0, 2).clear();
                }
                var response = Json.mapper().createObjectNode();
                response.set("id", request.get("id"));
                response.put("output", turn.answer());
                response.put("telemetry_export_ok", turn.exported());
                out.println(response);
                if (out.checkError()) {
                    throw new IOException("Response pipe closed");
                }
            }
            return 0;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            diagnostics.println("Evaluation session interrupted.");
            return 1;
        } catch (IOException | RuntimeException error) {
            diagnostics.println("Evaluation failed while reading a request or writing a response: " + describe(error));
            return 1;
        } finally {
            workers.shutdownNow();
        }
    }

    private static Turn answer(SocAssistant assistant, List<ChatMessage> history, String question, JsonNode settings,
                               String model, PrintStream diagnostics, AtomicReference<String> partial) {
        EvalTrace trace = openTrace(settings, model, diagnostics);
        try (trace) {
            String answer;
            boolean answered = false;
            try {
                var result = assistant.chat(history, question, trace == null ? AgentObserver.NONE : trace);
                answer = result.stoppedEarly() ? "Incomplete: " + result.text() : result.text();
                answered = true;
                for (String step : result.toolTrace()) {
                    diagnostics.println("tool: " + step);
                }
            } catch (LlmException error) {
                diagnostics.println("Model call failed: " + describe(error));
                answer = "I could not get a response from the language model.";
            } catch (RuntimeException error) {
                diagnostics.println("Agent turn failed: " + describe(error));
                answer = "I could not complete the investigation. Check the model configuration or tool availability.";
            }
            partial.set(answer);
            boolean exported = trace != null && trace.finish(answered);
            if (trace != null && !exported) {
                diagnostics.println("Trace export could not be confirmed.");
            }
            return new Turn(answer, exported);
        } catch (RuntimeException error) {
            diagnostics.println("Trace export could not be confirmed.");
            return new Turn(partial.get(), false);
        }
    }

    private static EvalTrace openTrace(JsonNode settings, String model, PrintStream diagnostics) {
        try {
            return EvalTrace.open(settings, model);
        } catch (RuntimeException error) {
            diagnostics.println("Trace exporter could not be initialized.");
            return null;
        }
    }

    /** Exception type and message for stderr diagnostics (messages never contain credentials). */
    static String describe(Throwable error) {
        if (error == null) {
            return "unknown error";
        }
        return error.getClass().getSimpleName() + (error.getMessage() != null ? ": " + error.getMessage() : "");
    }

    private record Turn(String answer, boolean exported) {}
}
