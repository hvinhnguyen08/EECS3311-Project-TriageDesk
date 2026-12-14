package ca.yorku.triagedesk.eval;

import ca.yorku.triagedesk.agent.ChatMessage;
import ca.yorku.triagedesk.agent.LlmReply;
import ca.yorku.triagedesk.agent.ToolCall;
import ca.yorku.triagedesk.util.Json;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EvalTraceTest {
    @Test
    void recordsModelAndToolSpansUnderTheInvocation() throws Exception {
        var exporter = new RecordingExporter(true);
        var call = new ToolCall("call1", "list_cases", "{}");
        try (var trace = new EvalTrace(exporter, "fixture")) {
            trace.onModelCall(Instant.now(), List.of(ChatMessage.user("What cases are open?")),
                    LlmReply.withToolCalls(call));
            trace.onToolCall(Instant.now(), call, "[]", false);
            assertTrue(trace.finish(true));
        }

        Map<String, SpanData> spans = exporter.spans.stream()
                .collect(Collectors.toMap(SpanData::getName, Function.identity()));
        var invocation = spans.get("invoke_agent triagedesk");
        var model = spans.get("chat fixture");
        var tool = spans.get("execute_tool list_cases");
        assertEquals(invocation.getSpanId(), model.getParentSpanId());
        assertEquals(invocation.getSpanId(), tool.getParentSpanId());
        assertEquals("fixture", attribute(model, "gen_ai.request.model"));
        assertEquals("What cases are open?", Json.mapper().readTree(attribute(model, "gen_ai.input.messages"))
                .path(0).path("content").asText());
        assertEquals("list_cases", Json.mapper().readTree(attribute(model, "gen_ai.output.messages"))
                .path(0).path("tool_calls").path(0).path("function").path("name").asText());
        assertEquals("{}", attribute(tool, "gen_ai.tool.call.arguments"));
        assertEquals("[]", attribute(tool, "gen_ai.tool.call.result"));
    }

    @Test
    void fastSpansNeverEndBeforeTheyStartAndStayInsideTheInvocation() {
        // Defect found during the Stage 3 preflight: with an instant (mock) model, KUMA rejected the
        // spans of a turn as trace_span_timing_invalid.
        var exporter = new RecordingExporter(true);
        var call = new ToolCall("c", "count_by", "{\"field\":\"srcIp\"}");
        try (var trace = new EvalTrace(exporter, "fixture")) {
            trace.onModelCall(Instant.now().minusSeconds(5), List.of(ChatMessage.user("q")), LlmReply.withToolCalls(call));
            for (int i = 0; i < 200; i++) {
                trace.onToolCall(Instant.now(), call, "{}", false);
                trace.onModelCall(Instant.now(), List.of(ChatMessage.user("q")), LlmReply.text("a"));
            }
            assertTrue(trace.finish(true));
        }
        SpanData invocation = exporter.spans.stream()
                .filter(s -> s.getName().equals("invoke_agent triagedesk")).findFirst().orElseThrow();
        assertEquals(401, exporter.spans.size() - 1);
        for (SpanData span : exporter.spans) {
            assertTrue(span.getEndEpochNanos() >= span.getStartEpochNanos(), span.getName() + " ends before it starts");
            assertTrue(span.getStartEpochNanos() >= invocation.getStartEpochNanos(), span.getName() + " starts before the invocation");
            assertTrue(span.getEndEpochNanos() <= invocation.getEndEpochNanos(), span.getName() + " ends after the invocation");
        }
    }

    @Test
    void aFailedExportIsNotConfirmed() {
        try (var trace = new EvalTrace(new RecordingExporter(false), "fixture")) {
            assertFalse(trace.finish(true));
        }
    }

    private static String attribute(SpanData span, String name) {
        return span.getAttributes().get(AttributeKey.stringKey(name));
    }

    private static final class RecordingExporter implements SpanExporter {
        final Collection<SpanData> spans = new ConcurrentLinkedQueue<>();
        final boolean accept;

        RecordingExporter(boolean accept) {
            this.accept = accept;
        }

        @Override
        public CompletableResultCode export(Collection<SpanData> batch) {
            spans.addAll(batch);
            return accept ? CompletableResultCode.ofSuccess() : CompletableResultCode.ofFailure();
        }

        @Override
        public CompletableResultCode flush() { return CompletableResultCode.ofSuccess(); }

        @Override
        public CompletableResultCode shutdown() { return CompletableResultCode.ofSuccess(); }
    }
}
