package ca.yorku.triagedesk.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs the real entry point, {@code TriageDeskCli --eval-session}, as a separate JVM process, the way the KUMA runner
 * starts {@code java -jar my-agent.jar --eval-session}. It uses the offline mock model and an empty working directory,
 * so no {@code .env} file and no API key is ever read.
 */
class EvalMainProcessTest {

    @TempDir
    Path workDir;

    private Process start() throws IOException {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var builder = new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"),
                "ca.yorku.triagedesk.cli.TriageDeskCli", "--eval-session");
        builder.directory(workDir.toFile());
        Map<String, String> env = builder.environment();
        env.keySet().removeIf(k -> k.startsWith("LLM_") || k.endsWith("_API_KEY"));
        env.put("LLM_PROVIDER", "mock");
        env.put("TRIAGEDESK_EVAL_SAMPLES", Path.of("samples").toAbsolutePath().toString());
        env.put("TRIAGEDESK_DATA_DIR", workDir.resolve("data").toString());
        return builder.start();
    }

    private static List<String> lines(Process p) throws IOException {
        List<String> out = new ArrayList<>();
        try (var r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line; (line = r.readLine()) != null; ) {
                out.add(line);
            }
        }
        return out;
    }

    @Test
    @DisplayName("two inputs in one process give two JSON lines with matching ids, then exit 0 at EOF")
    void answersEachInputAndExitsZero() throws Exception {
        Process p = start();
        try (Writer in = new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8)) {
            in.write("{\"id\":\"a1\",\"input\":\"How many failed SSH logins came from 203.0.113.7?\",\"otlp\":{}}\n");
            in.write("{\"id\":\"a2\",\"input\":\"Which open case covers it?\",\"otlp\":{}}\n");
        }
        List<String> out = lines(p);
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "the session ends after EOF");
        assertEquals(0, p.exitValue(), String.join("\n", out));
        assertEquals(2, out.size(), "stdout holds exactly one JSON line per input: " + out);
        for (int i = 0; i < 2; i++) {
            JsonNode response = Json.mapper().readTree(out.get(i));
            assertEquals("a" + (i + 1), response.path("id").asText());
            assertFalse(response.path("output").asText().isBlank());
            assertTrue(response.has("telemetry_export_ok"));
        }
    }

    @Test
    @DisplayName("a malformed request line makes the process exit non-zero without writing to stdout")
    void malformedLineExitsNonZero() throws Exception {
        Process p = start();
        try (Writer in = new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8)) {
            in.write("this is not json\n");
        }
        List<String> out = lines(p);
        assertTrue(p.waitFor(60, TimeUnit.SECONDS));
        assertEquals(1, p.exitValue());
        assertTrue(out.isEmpty(), "no partial protocol output: " + out);
    }
}
