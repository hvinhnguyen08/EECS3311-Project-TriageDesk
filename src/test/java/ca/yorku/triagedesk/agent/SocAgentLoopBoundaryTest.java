package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.AgentResult;
import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.testutil.SampleData;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The deterministic safeguards of SocAgent.runLoop: step limit, refused tools, tool errors,
 * result truncation and token accounting. The model is a scripted MockLlmClient (no network).
 */
class SocAgentLoopBoundaryTest {

    private static final List<String> EVENT_TOOLS = List.of(SearchEventsTool.NAME, CountByTool.NAME);

    @TempDir
    Path dataDir;

    private ToolRegistry tools;

    @BeforeEach
    void setUp() {
        EventStore store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
        tools = new ToolRegistry().register(new SearchEventsTool(store)).register(new CountByTool(store));
    }

    /** A tool with a fixed behaviour, for results the real tools cannot produce. */
    private static Tool tool(String name, Function<String, String> body) {
        return new Tool() {
            public String name() { return name; }
            public String description() { return "test tool " + name; }
            public String parameters() { return "{\"type\":\"object\",\"properties\":{}}"; }
            public String execute(String argsJson) { return body.apply(argsJson); }
        };
    }

    private static LlmReply callTool(String id, String name, String args) {
        return LlmReply.withToolCalls(new ToolCall(id, name, args));
    }

    /** The content of the last message (the tool result) in the given request. */
    private static String lastMessage(MockLlmClient llm, int request) {
        List<ChatMessage> msgs = llm.getRequests().get(request);
        return msgs.get(msgs.size() - 1).content();
    }

    // ---- step limit -------------------------------------------------------------------

    @ParameterizedTest(name = "maxSteps={0}")
    @ValueSource(ints = {1, 2, 3, 6})
    @DisplayName("A model that never stops calling tools gets exactly maxSteps tool steps, then one final call without tools")
    void stepLimitIsExactAndFollowedByOneToolFreeCall(int maxSteps) {
        AtomicInteger n = new AtomicInteger();
        MockLlmClient llm = new MockLlmClient(msgs -> msgs.get(msgs.size() - 1).content().equals(SocAgent.STEP_LIMIT_PROMPT)
                ? LlmReply.text("Best effort answer.")
                : callTool("c" + n.incrementAndGet(), CountByTool.NAME, "{\"field\":\"srcIp\"}"));

        AgentResult r = new SocAgent(llm, tools, maxSteps).runLoop("s", "p", EVENT_TOOLS);

        assertTrue(r.stoppedEarly());
        assertEquals("Best effort answer.", r.text());
        assertEquals(maxSteps, r.toolTrace().size(), "one executed tool call per step");
        assertEquals(maxSteps + 1, llm.getRequests().size(), "maxSteps tool steps plus the final answer");
        for (int i = 0; i < maxSteps; i++) {
            assertEquals(2, llm.getToolSpecs().get(i).size(), "tools are offered in step " + (i + 1));
        }
        assertEquals(List.of(), llm.getToolSpecs().get(maxSteps), "the final call offers no tools");
        assertEquals(SocAgent.STEP_LIMIT_PROMPT, lastMessage(llm, maxSteps));
    }

    @Test
    @DisplayName("An answer given in the last allowed step is complete: no extra call, not stopped early")
    void answerOnTheLastAllowedStepIsNotStoppedEarly() {
        MockLlmClient llm = new MockLlmClient(
                callTool("1", CountByTool.NAME, "{\"field\":\"user\"}"),
                LlmReply.text("Final."));

        AgentResult r = new SocAgent(llm, tools, 2).runLoop("s", "p", EVENT_TOOLS);

        assertFalse(r.stoppedEarly());
        assertEquals("Final.", r.text());
        assertEquals(2, llm.getRequests().size());
        assertEquals(0, llm.remainingScriptedReplies());
    }

    @Test
    @DisplayName("Tool calls in the final no-tools reply are ignored, never executed")
    void toolCallsInTheFinalReplyAreNotExecuted() {
        AtomicInteger executions = new AtomicInteger();
        tools.register(tool("probe", a -> "run " + executions.incrementAndGet()));
        MockLlmClient llm = new MockLlmClient(
                callTool("1", "probe", "{}"),
                new LlmReply("Partial.", List.of(new ToolCall("2", "probe", "{}")), 0, 0));

        AgentResult r = new SocAgent(llm, tools, 1).runLoop("s", "p", List.of("probe"));

        assertTrue(r.stoppedEarly());
        assertEquals("Partial.", r.text());
        assertEquals(1, executions.get(), "only the call made within the step limit ran");
        assertEquals(1, r.toolTrace().size());
    }

    @ParameterizedTest(name = "maxSteps={0}")
    @ValueSource(ints = {0, -1, Integer.MIN_VALUE})
    @DisplayName("A step limit below 1 is rejected when the agent is built")
    void stepLimitBelowOneIsRejected(int maxSteps) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new SocAgent(new MockLlmClient(), tools, maxSteps));
        assertEquals("maxSteps must be at least 1", e.getMessage());
    }

    // ---- refused tools ------------------------------------------------------------------

    @Test
    @DisplayName("A tool the registry does not know is refused with the list of available tools, and the loop goes on")
    void unknownToolIsRefusedAndTheLoopContinues() {
        MockLlmClient llm = new MockLlmClient(
                callTool("x", "shell_exec", "{\"cmd\":\"rm -rf /\"}"),
                callTool("y", CountByTool.NAME, "{\"field\":\"source\"}"),
                LlmReply.text("ok"));

        AgentResult r = new SocAgent(llm, tools, 6).runLoop("s", "p", EVENT_TOOLS);

        assertEquals("ok", r.text());
        assertFalse(r.stoppedEarly());
        assertEquals("ERROR: tool 'shell_exec' is not available for this task. Available tools: search_events, count_by",
                lastMessage(llm, 1));
        assertTrue(lastMessage(llm, 2).startsWith("{\"field\":\"source\""), "the next valid call still runs");
        assertTrue(r.toolTrace().get(0).startsWith("shell_exec {\"cmd\":\"rm -rf /\"} -> ERROR"), r.toolTrace().get(0));
    }

    @Test
    @DisplayName("The response plan offers no tools; a tool call is refused with an empty tool list")
    void responsePlanTaskRefusesEveryTool() {
        MockLlmClient llm = new MockLlmClient(
                callTool("x", SearchEventsTool.NAME, "{}"),
                LlmReply.text("1. Block the IP"));

        AgentResult r = new SocAgent(llm, tools, 6).runLoop("s", "p", List.of());

        assertEquals(List.of(), llm.getToolSpecs().get(0));
        assertEquals("ERROR: tool 'search_events' is not available for this task. Available tools: ", lastMessage(llm, 1));
        assertEquals("1. Block the IP", r.text());
    }

    @Test
    @DisplayName("The log summary cannot use lookup_ioc even when it is registered (it only reads the file)")
    void summaryRefusesLookupIocEvenWhenRegistered() {
        AtomicInteger lookups = new AtomicInteger();
        tools.register(tool(LookupIocTool.NAME, a -> "looked up " + lookups.incrementAndGet()));
        MockLlmClient llm = new MockLlmClient(
                callTool("x", LookupIocTool.NAME, "{\"value\":\"203.0.113.7\"}"),
                LlmReply.text("summary"));

        new SocAgent(llm, tools, 6).summarize("auth.log", 35, "range");

        assertEquals(2, llm.getToolSpecs().get(0).size());
        assertTrue(llm.getToolSpecs().get(0).stream().noneMatch(s -> s.contains(LookupIocTool.NAME)));
        assertTrue(lastMessage(llm, 1).startsWith("ERROR: tool 'lookup_ioc' is not available"));
        assertEquals(0, lookups.get());
    }

    // ---- tool failures -------------------------------------------------------------------

    static Stream<Arguments> throwingTools() {
        return Stream.of(
                Arguments.of(new IllegalArgumentException("'field' is required"), "ERROR: 'field' is required"),
                Arguments.of(new IllegalStateException("store is closed"), "ERROR: store is closed"),
                Arguments.of(new NullPointerException(), "ERROR: NullPointerException"),
                Arguments.of(new LlmException("intel service down"), "ERROR: intel service down"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("throwingTools")
    @DisplayName("A tool that throws becomes an ERROR tool result for the model, not a crash")
    void throwingToolBecomesAnErrorResult(RuntimeException thrown, String expected) {
        tools.register(tool("boom", a -> { throw thrown; }));
        MockLlmClient llm = new MockLlmClient(callTool("b", "boom", "{}"), LlmReply.text("recovered"));

        AgentResult r = new SocAgent(llm, tools, 6).runLoop("s", "p", List.of("boom"));

        assertEquals("recovered", r.text());
        assertEquals(expected, lastMessage(llm, 1));
        assertEquals("b", llm.getRequests().get(1).get(3).toolCallId());
    }

    @Test
    @DisplayName("A tool that returns null sends an empty result")
    void nullToolResultIsSentAsEmptyText() {
        tools.register(tool("silent", a -> null));
        MockLlmClient llm = new MockLlmClient(callTool("s", "silent", "{}"), LlmReply.text("ok"));

        AgentResult r = new SocAgent(llm, tools, 6).runLoop("s", "p", List.of("silent"));

        assertEquals("", lastMessage(llm, 1));
        assertEquals("silent {} -> ", r.toolTrace().get(0));
    }

    static Stream<Arguments> badArguments() {
        return Stream.of(
                Arguments.of(SearchEventsTool.NAME, "not json", "ERROR: Arguments are not valid JSON: not json"),
                Arguments.of(SearchEventsTool.NAME, "[1,2]", "ERROR: Arguments must be a JSON object"),
                Arguments.of(SearchEventsTool.NAME, "\"srcIp\"", "ERROR: Arguments must be a JSON object"),
                Arguments.of(SearchEventsTool.NAME, "{\"srcIp\":[\"a\"]}", "ERROR: Argument 'srcIp' must be a single value"),
                Arguments.of(SearchEventsTool.NAME, "{\"limit\":\"many\"}", "ERROR: 'limit' must be a number: many"),
                Arguments.of(SearchEventsTool.NAME, "{\"since\":\"yesterday\"}", "ERROR: Invalid time for 'since': yesterday"),
                Arguments.of(SearchEventsTool.NAME, "{\"minLevel\":\"high\"}", "ERROR: minLevel must be a number: high"),
                Arguments.of(CountByTool.NAME, "{}", "ERROR: 'field' is required"),
                Arguments.of(CountByTool.NAME, "{\"field\":\"  \"}", "ERROR: 'field' is required"),
                Arguments.of(CountByTool.NAME, "{\"field\":{\"name\":\"srcIp\"}}", "ERROR: Argument 'field' must be a single value"),
                Arguments.of(CountByTool.NAME, "{\"field\":\"srcIp\",\"top\":true}", "ERROR: 'top' must be a number: true"));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("badArguments")
    @DisplayName("Invalid JSON, missing required arguments and wrong types are explained to the model")
    void invalidArgumentsAreReturnedAsErrors(String toolName, String args, String expectedStart) {
        MockLlmClient llm = new MockLlmClient(callTool("a", toolName, args), LlmReply.text("ok"));

        AgentResult r = new SocAgent(llm, tools, 6).runLoop("s", "p", EVENT_TOOLS);

        assertEquals("ok", r.text());
        String sent = lastMessage(llm, 1);
        assertTrue(sent.startsWith(expectedStart), sent);
    }

    // ---- result truncation -----------------------------------------------------------------

    @ParameterizedTest(name = "length {0}")
    @ValueSource(ints = {0, 1, 5999, 6000, 6001, 20_000})
    @DisplayName("Tool results longer than 6000 characters are cut with a marker; up to 6000 they are sent whole")
    void toolResultTruncationBoundary(int length) {
        String full = "x".repeat(length);
        tools.register(tool("sized", a -> full));
        MockLlmClient llm = new MockLlmClient(callTool("s", "sized", "{}"), LlmReply.text("ok"));

        new SocAgent(llm, tools, 6).runLoop("s", "p", List.of("sized"));

        String sent = lastMessage(llm, 1);
        if (length <= SocAgent.MAX_TOOL_RESULT_CHARS) {
            assertEquals(full, sent);
        } else {
            assertEquals("x".repeat(SocAgent.MAX_TOOL_RESULT_CHARS) + "... [truncated: use filters or a smaller limit]", sent);
        }
    }

    @Test
    @DisplayName("The analyst's trace line collapses whitespace and shows at most 120 characters of the result")
    void traceEntryIsOneShortLine() {
        String result = "line1\n\n   line2\t" + "y".repeat(300);

        String entry = SocAgent.traceEntry(new ToolCall("1", "count_by", "{\n  \"field\": \"srcIp\"\n}"), result);

        assertEquals("count_by { \"field\": \"srcIp\" } -> line1 line2 " + "y".repeat(120 - "line1 line2 ".length()) + "...", entry);
        assertFalse(entry.contains("\n"));
    }

    // ---- token usage and model failures ----------------------------------------------------

    @Test
    @DisplayName("Token usage adds up every model call of a task, including the final step-limit call")
    void tokenUsageIsSummedOverAllCalls() {
        MockLlmClient llm = new MockLlmClient(
                new LlmReply("", List.of(new ToolCall("1", CountByTool.NAME, "{\"field\":\"srcIp\"}")), 1000, 30),
                new LlmReply("", List.of(new ToolCall("2", CountByTool.NAME, "{\"field\":\"user\"}")), 1400, 25),
                new LlmReply("Partial.", List.of(), 1800, 60));
        SocAgent agent = new SocAgent(llm, tools, 2);

        agent.runLoop("s", "p", EVENT_TOOLS);

        assertEquals(new TokenUsage(4200, 115, 3), agent.getLastUsage());
    }

    @Test
    @DisplayName("Each task reports its own usage; a second task does not add to the first")
    void tokenUsageIsPerTask() {
        MockLlmClient llm = new MockLlmClient(new LlmReply("a", List.of(), 500, 5), new LlmReply("b", List.of(), 70, 7));
        SocAgent agent = new SocAgent(llm, tools, 6);
        assertEquals(TokenUsage.NONE, agent.getLastUsage());

        agent.runLoop("s", "first", EVENT_TOOLS);
        assertEquals(new TokenUsage(500, 5, 1), agent.getLastUsage());
        agent.runLoop("s", "second", EVENT_TOOLS);
        assertEquals(new TokenUsage(70, 7, 1), agent.getLastUsage());
    }

    @Test
    @DisplayName("An LlmException from the client keeps its readable message and the usage of the calls already made")
    void modelFailureMidTaskPropagatesWithItsMessage() {
        LlmException outage = new LlmException("AI service unavailable (HTTP 503).");
        AtomicInteger calls = new AtomicInteger();
        MockLlmClient llm = new MockLlmClient(msgs -> {
            if (calls.incrementAndGet() == 1) {
                return new LlmReply("", List.of(new ToolCall("1", CountByTool.NAME, "{\"field\":\"srcIp\"}")), 300, 10);
            }
            throw outage;
        });
        SocAgent agent = new SocAgent(llm, tools, 6);

        LlmException e = assertThrows(LlmException.class, () -> agent.answer("Who?", "ctx"));

        assertSame(outage, e, "the client's exception is not wrapped or swallowed");
        assertEquals("AI service unavailable (HTTP 503).", e.getMessage());
        assertEquals(new TokenUsage(300, 10, 1), agent.getLastUsage());
    }
}
