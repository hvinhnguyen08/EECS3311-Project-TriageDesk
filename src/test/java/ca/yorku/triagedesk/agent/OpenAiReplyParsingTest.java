package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Offline tests of OpenAiClient's request building and reply parsing: no server is contacted. */
class OpenAiReplyParsingTest {

    private final OpenAiClient client = new OpenAiClient("http://127.0.0.1:9/v1//", null, "test-model", Duration.ofSeconds(1));

    private static String replyWithArguments(String argumentsField) {
        return "{\"choices\":[{\"message\":{\"content\":null,\"tool_calls\":[{\"id\":\"c1\",\"type\":\"function\","
                + "\"function\":{\"name\":\"count_by\"" + argumentsField + "}}]}}]}";
    }

    @ParameterizedTest(name = "arguments{0}")
    @CsvSource(delimiter = '|', value = {
            "                                    | {}",
            ",\"arguments\":\"\"                  | {}",
            ",\"arguments\":\"   \"               | {}",
            ",\"arguments\":null                  | {}",
            ",\"arguments\":\"{\\\"field\\\":\\\"srcIp\\\"}\" | {\"field\":\"srcIp\"}",
            ",\"arguments\":{\"field\":\"user\"}  | {\"field\":\"user\"}",
            ",\"arguments\":\"not json\"          | not json"})
    @DisplayName("Tool-call arguments as a string, an object, empty or missing are all turned into argument text")
    void toolCallArgumentShapes(String argumentsField, String expected) {
        LlmReply reply = client.parseReply(replyWithArguments(argumentsField == null ? "" : argumentsField));

        assertEquals("", reply.text(), "null content becomes empty text");
        assertEquals(1, reply.toolCalls().size());
        assertEquals("count_by", reply.toolCalls().get(0).name());
        assertEquals(expected, reply.toolCalls().get(0).argumentsJson(),
                "invalid argument text is passed on, so the agent can return the error to the model");
    }

    @Test
    @DisplayName("Missing or partial usage counts as 0 tokens")
    void missingUsageIsZero() {
        LlmReply none = client.parseReply("{\"choices\":[{\"message\":{\"content\":\"hi\"}}]}");
        LlmReply partial = client.parseReply("{\"choices\":[{\"message\":{\"content\":\"hi\"}}],\"usage\":{\"prompt_tokens\":42}}");

        assertEquals(0, none.promptTokens());
        assertEquals(0, none.completionTokens());
        assertEquals(42, partial.promptTokens());
        assertEquals(0, partial.completionTokens());
    }

    @ParameterizedTest(name = "[{index}] \"{0}\"")
    @ValueSource(strings = {"", "<html>502 Bad Gateway</html>", "{}", "{\"choices\":[]}", "{\"choices\":{}}",
            "{\"error\":{\"message\":\"overloaded\"}}"})
    @DisplayName("A body that is not JSON or has no choices[0].message is an LlmException with a readable message")
    void unusableBodiesAreLlmExceptions(String body) {
        LlmException e = assertThrows(LlmException.class, () -> client.parseReply(body));

        assertTrue(e.getMessage().startsWith("AI service returned"), e.getMessage());
    }

    @Test
    @DisplayName("Without a key no Authorization is needed, trailing slashes in the base URL are removed, and no tools means no tool_choice")
    void requestBodyWithoutTools() throws Exception {
        JsonNode body = Json.mapper().readTree(client.requestBody(
                List.of(ChatMessage.system("s"), ChatMessage.assistant("text")), null));

        assertEquals("test-model", body.path("model").asText());
        assertFalse(body.has("tools"));
        assertFalse(body.has("tool_choice"));
        assertEquals("text", body.path("messages").get(1).path("content").asText());
        assertFalse(body.path("messages").get(1).has("tool_calls"));
        assertEquals("openai-compatible test-model at 127.0.0.1", client.describe());
    }
}
