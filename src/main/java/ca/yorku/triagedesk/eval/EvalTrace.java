package ca.yorku.triagedesk.eval;

import ca.yorku.triagedesk.agent.AgentObserver;
import ca.yorku.triagedesk.agent.ChatMessage;
import ca.yorku.triagedesk.agent.LlmReply;
import ca.yorku.triagedesk.agent.OpenAiClient;
import ca.yorku.triagedesk.agent.ToolCall;
import com.fasterxml.jackson.databind.JsonNode;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import io.opentelemetry.sdk.trace.export.SpanExporter;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

/** Captures one input's agent operations and checks delivery to its collector. */
final class EvalTrace implements AgentObserver, AutoCloseable {
    private final CheckedExporter exporter;
    private final SdkTracerProvider provider;
    private final Tracer tracer;
    private final Span invocation;
    private final String model;
    // Every timestamp comes from Instant.now() so start <= end and children stay inside the
    // invocation; mixing explicit Instants with the SDK's own clock let short spans end before
    // they started (KUMA reported trace_span_timing_invalid).
    private final Instant invocationStart;
    private Instant lastEnd;

    static EvalTrace open(JsonNode settings, String model) {
        String prefix = "Authorization=";
        String endpoint = settings.path("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").asText();
        String protocol = settings.path("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL").asText();
        String headers = settings.path("OTEL_EXPORTER_OTLP_TRACES_HEADERS").asText();
        if (!protocol.equals("http/protobuf") || !headers.startsWith(prefix + "Bearer ")) {
            throw new IllegalArgumentException("Expected the course runner's OTLP HTTP settings");
        }
        return new EvalTrace(OtlpHttpSpanExporter.builder()
                .setEndpoint(endpoint)
                .addHeader("Authorization", headers.substring(prefix.length()))
                .setTimeout(Duration.ofSeconds(3))
                .build(), model);
    }

    EvalTrace(SpanExporter exporter, String model) {
        this.exporter = new CheckedExporter(exporter);
        this.model = model;
        provider = SdkTracerProvider.builder()
                .addSpanProcessor(BatchSpanProcessor.builder(this.exporter)
                        .setExporterTimeout(Duration.ofSeconds(4)).build())
                .build();
        tracer = provider.get("ca.yorku.triagedesk.eval");
        invocationStart = Instant.now();
        lastEnd = invocationStart;
        invocation = tracer.spanBuilder("invoke_agent triagedesk")
                .setNoParent()
                .setStartTimestamp(invocationStart)
                .setAttribute("gen_ai.operation.name", "invoke_agent")
                .startSpan();
    }

    @Override
    public void onModelCall(Instant started, List<ChatMessage> messages, LlmReply reply) {
        Instant start = clamp(started);
        Span span = child("chat " + model, start)
                .setAttribute("gen_ai.operation.name", "chat")
                .setAttribute("gen_ai.system", "openai")
                .setAttribute("gen_ai.request.model", model)
                .setAttribute("gen_ai.input.messages", OpenAiClient.encodeMessages(messages).toString());
        try {
            var output = reply == null ? List.<ChatMessage>of() : List.of(
                    ChatMessage.assistantToolCalls(reply.text(), reply.toolCalls()));
            span.setAttribute("gen_ai.output.messages", OpenAiClient.encodeMessages(output).toString());
            span.setStatus(reply == null ? StatusCode.ERROR : StatusCode.OK);
        } finally {
            span.end(endAfter(start));
        }
    }

    @Override
    public void onToolCall(Instant started, ToolCall call, String result, boolean error) {
        Instant start = clamp(started);
        child("execute_tool " + call.name(), start)
                .setAttribute("gen_ai.operation.name", "execute_tool")
                .setAttribute("gen_ai.tool.name", call.name())
                .setAttribute("gen_ai.tool.call.arguments", call.argumentsJson())
                .setAttribute("gen_ai.tool.call.result", result)
                .setStatus(error ? StatusCode.ERROR : StatusCode.OK)
                .end(endAfter(start));
    }

    /** A child never starts before the invocation. */
    private Instant clamp(Instant started) {
        return started == null || started.isBefore(invocationStart) ? invocationStart : started;
    }

    /** Now, but never before the span's start; remembered so the invocation ends after all children. */
    private synchronized Instant endAfter(Instant start) {
        Instant now = Instant.now();
        Instant end = now.isBefore(start) ? start : now;
        if (end.isAfter(lastEnd)) {
            lastEnd = end;
        }
        return end;
    }

    private Span child(String name, Instant started) {
        return tracer.spanBuilder(name).setParent(Context.root().with(invocation))
                .setStartTimestamp(started).startSpan();
    }

    boolean finish(boolean answered) {
        invocation.setStatus(answered ? StatusCode.OK : StatusCode.ERROR);
        invocation.end(endAfter(lastEnd));
        boolean flushed = provider.forceFlush().join(4, TimeUnit.SECONDS).isSuccess();
        return flushed && !exporter.exports.isEmpty()
                && CompletableResultCode.ofAll(exporter.exports).join(4, TimeUnit.SECONDS).isSuccess();
    }

    @Override
    public void close() {
        invocation.end(endAfter(lastEnd));
        provider.close();
    }

    private static final class CheckedExporter implements SpanExporter {
        private final SpanExporter delegate;
        private final Collection<CompletableResultCode> exports = new ConcurrentLinkedQueue<>();

        CheckedExporter(SpanExporter delegate) {
            this.delegate = delegate;
        }

        @Override
        public CompletableResultCode export(Collection<SpanData> spans) {
            CompletableResultCode result = delegate.export(spans);
            exports.add(result);
            return result;
        }

        @Override
        public CompletableResultCode flush() { return delegate.flush(); }

        @Override
        public CompletableResultCode shutdown() { return delegate.shutdown(); }
    }
}
