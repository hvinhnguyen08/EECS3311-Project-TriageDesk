package ca.yorku.triagedesk.eval;

import ca.yorku.triagedesk.agent.ChatMessage;
import ca.yorku.triagedesk.agent.LlmException;
import ca.yorku.triagedesk.agent.LlmReply;
import ca.yorku.triagedesk.agent.MockLlmClient;
import ca.yorku.triagedesk.agent.ToolCall;
import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.facade.SocAssistant;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class EvalMainTest {
    @TempDir Path data;
    private final ByteArrayOutputStream output = new ByteArrayOutputStream();
    private final ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();

    @Test
    void keepsImportedStateAndConversationAcrossInputs() throws Exception {
        var model = new MockLlmClient(LlmReply.withToolCalls(new ToolCall("call1", "list_cases", "{}")),
                LlmReply.text("There are three cases."), LlmReply.text("Two relate to authentication."));
        assertEquals(0, run(request("first", "What cases are open?") + request("second", "And how many relate to auth?"),
                model, Duration.ofSeconds(5)));

        var lines = responses();
        assertEquals(2, lines.size());
        assertEquals("first", lines.get(0).path("id").asText());
        assertEquals("second", lines.get(1).path("id").asText());
        assertFalse(lines.get(0).path("telemetry_export_ok").booleanValue());
        assertEquals("Two relate to authentication.", lines.get(1).path("output").asText());

        var calls = model.getRequests();
        assertEquals(3, Json.mapper().readTree(calls.get(1).getLast().content()).size());
        var followUp = calls.getLast();
        assertEquals(ChatMessage.user("What cases are open?"), followUp.get(1));
        assertEquals(ChatMessage.assistant("There are three cases."), followUp.get(2));
    }

    @Test
    void rejectsMalformedRequestsAndMissingIds() throws Exception {
        var model = new MockLlmClient(LlmReply.text("ok"));
        assertEquals(1, run(request("first", "hello") + "{} {}\n", model, Duration.ofSeconds(5)));
        assertEquals(1, responses().size());
        output.reset();
        assertEquals(1, run("{\"input\":\"hello\",\"otlp\":{}}\n", model, Duration.ofSeconds(5)));
        assertTrue(responses().isEmpty());
    }

    @Test
    void modelFailureReturnsAnAnswerAndTheNextTurnContinues() throws Exception {
        var model = new MockLlmClient(messages -> {
            if (messages.getLast().content().equals("fail")) {
                throw new LlmException("Fixture failure");
            }
            return LlmReply.text("Recovered.");
        });
        assertEquals(0, run(request("first", "fail") + request("second", "retry"), model, Duration.ofSeconds(5)));
        var lines = responses();
        assertEquals(2, lines.size());
        assertTrue(lines.get(0).path("output").asText().contains("language model"));
        assertEquals("Recovered.", lines.get(1).path("output").asText());
    }

    @Test
    void timesOutOneInputAndContinues() throws Exception {
        var model = new MockLlmClient(messages -> {
            if (messages.getLast().content().equals("slow")) {
                try {
                    Thread.sleep(Duration.ofSeconds(30));
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                    throw new LlmException("Interrupted fixture", error);
                }
            }
            return LlmReply.text("Ready.");
        });
        assertTimeoutPreemptively(Duration.ofSeconds(5), () ->
                assertEquals(0, run(request("first", "slow") + request("second", "fast"),
                        model, Duration.ofMillis(250))));
        var lines = responses();
        assertEquals(2, lines.size());
        assertTrue(lines.get(0).path("output").asText().startsWith("Incomplete:"));
        assertFalse(lines.get(0).path("telemetry_export_ok").booleanValue());
        assertEquals("Ready.", lines.get(1).path("output").asText());
    }

    private int run(String lines, MockLlmClient model, Duration timeout) {
        var assistant = SocAssistant.create(AppConfig.load(null, Map.of()), data, model);
        for (String file : List.of("alerts.json", "auth.log", "access.log")) {
            assistant.importFile(Path.of("samples", file));
        }
        assistant.runDetections();
        return EvalMain.run(new ByteArrayInputStream(lines.getBytes(StandardCharsets.UTF_8)), output,
                new PrintStream(diagnostics, true, StandardCharsets.UTF_8), assistant, "mock", timeout);
    }

    private static String request(String id, String input) {
        var line = Json.mapper().createObjectNode().put("id", id).put("input", input);
        line.putObject("otlp"); // No exporter starts in these network-free tests.
        return line + "\n";
    }

    private List<JsonNode> responses() throws Exception {
        var reader = Json.mapper().readerFor(JsonNode.class)
                .with(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
        var lines = new java.util.ArrayList<JsonNode>();
        for (String line : output.toString(StandardCharsets.UTF_8).lines().toList()) {
            lines.add(reader.readValue(line));
        }
        return lines;
    }
}
