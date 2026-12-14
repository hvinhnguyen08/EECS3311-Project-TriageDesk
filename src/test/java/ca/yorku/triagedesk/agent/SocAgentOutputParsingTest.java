package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.attack.AttackMapper;
import ca.yorku.triagedesk.attack.MappingResult;
import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.detect.DetectionEngine;
import ca.yorku.triagedesk.domain.AgentResult;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.TriageVerdict;
import ca.yorku.triagedesk.domain.Verdict;
import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.testutil.SampleData;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Validation of the model's final answers: the triage verdict (F06, C2), the response plan
 * (F10, C23) and ATT&CK suggestions (F08, C22). Nothing the model says is trusted as is.
 */
class SocAgentOutputParsingTest {

    private static final List<String> TRACE = List.of("count_by {} -> {}");

    @TempDir
    Path dataDir;

    private ToolRegistry tools;
    private Case sshCase;

    @BeforeEach
    void setUp() {
        EventStore store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
        tools = new ToolRegistry().register(new SearchEventsTool(store)).register(new CountByTool(store));
        var findings = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of())).runAll(SampleData.authLog());
        sshCase = new Case("CASE-0001", "SSH", findings, Clock.fixed(Instant.parse("2026-11-03T12:00:00Z"), ZoneOffset.UTC));
    }

    private static TriageVerdict verdictOf(String text) {
        return SocAgent.parseVerdict(new AgentResult(text, TRACE, false));
    }

    // ---- triage verdict --------------------------------------------------------------------

    @Test
    @DisplayName("A verdict wrapped in ```json fences with prose around it is accepted")
    void fencedJsonVerdictIsAccepted() {
        TriageVerdict v = verdictOf("Here is my verdict:\n```json\n{\"verdict\":\"TRUE_POSITIVE\",\"confidence\":0.9,"
                + "\"reasoning\":\"13 failures then a login\"}\n```\nLet me know if you need more.");

        assertEquals(Verdict.TRUE_POSITIVE, v.verdict());
        assertEquals(0.9, v.confidence(), 1e-9);
        assertEquals("13 failures then a login", v.reasoning());
        assertEquals(TRACE, v.toolTrace(), "the tool trace is kept with the verdict");
    }

    @ParameterizedTest(name = "verdict {0}")
    @ValueSource(strings = {"\"MALICIOUS\"", "\"\"", "\"suspicious\"", "1", "null", "true", "[\"BENIGN\"]"})
    @DisplayName("A verdict value outside the enum gives NEEDS_REVIEW with confidence 0, even with a valid confidence")
    void unknownVerdictValueGivesNeedsReview(String verdictJson) {
        TriageVerdict v = verdictOf("{\"verdict\":" + verdictJson + ",\"confidence\":0.95,\"reasoning\":\"r\"}");

        assertEquals(Verdict.NEEDS_REVIEW, v.verdict());
        assertEquals(0.0, v.confidence());
        assertTrue(v.reasoning().startsWith("Unknown verdict '"), v.reasoning());
        assertTrue(v.reasoning().endsWith("r"), "the model's reasoning is kept for the analyst");
    }

    @ParameterizedTest(name = "\"{0}\" -> {1}")
    @CsvSource({
            "TRUE_POSITIVE, TRUE_POSITIVE",
            "true positive, TRUE_POSITIVE",
            "True-Positive, TRUE_POSITIVE",
            "tp, TRUE_POSITIVE",
            "FP, FALSE_POSITIVE",
            "'  benign  ', BENIGN",
            "needs review, NEEDS_REVIEW",
            "needs-review, NEEDS_REVIEW",
            "Needs_Review, NEEDS_REVIEW"})
    @DisplayName("Lenient spellings of a known verdict are accepted with the model's confidence")
    void lenientVerdictSpellingsKeepTheConfidence(String verdictText, Verdict expected) {
        TriageVerdict v = verdictOf("{\"verdict\":\"" + verdictText + "\",\"confidence\":0.4,\"reasoning\":\"why\"}");

        assertEquals(expected, v.verdict());
        assertEquals(0.4, v.confidence(), 1e-9, "a spelling Verdict.parse accepts must not be treated as unknown");
        assertEquals("why", v.reasoning());
    }

    @ParameterizedTest(name = "confidence {0} -> {1}")
    @CsvSource({
            "0, 0.0",
            "0.0001, 0.0001",
            "0.5, 0.5",
            "1, 1.0",
            "1.0, 1.0",
            "85, 0.85",
            "100, 1.0",
            "'\"0.7\"', 0.7"})
    @DisplayName("Confidence in [0, 1] is used as is; a whole percentage up to 100 is scaled to [0, 1]")
    void validConfidenceBoundaries(String confidenceJson, double expected) {
        TriageVerdict v = verdictOf("{\"verdict\":\"BENIGN\",\"confidence\":" + confidenceJson + ",\"reasoning\":\"r\"}");

        assertEquals(Verdict.BENIGN, v.verdict());
        assertEquals(expected, v.confidence(), 1e-9);
    }

    @ParameterizedTest(name = "confidence {0}")
    @ValueSource(strings = {"-0.01", "-50", "100.01", "250", "\"high\"", "null", "\"\""})
    @DisplayName("Confidence below 0, above 100, non-numeric or null makes the verdict NEEDS_REVIEW")
    void invalidConfidenceGivesNeedsReview(String confidenceJson) {
        TriageVerdict v = verdictOf("{\"verdict\":\"TRUE_POSITIVE\",\"confidence\":" + confidenceJson + ",\"reasoning\":\"r\"}");

        assertEquals(Verdict.NEEDS_REVIEW, v.verdict());
        assertEquals(0.0, v.confidence());
        assertEquals("Missing or invalid confidence. r", v.reasoning());
    }

    @ParameterizedTest(name = "[{index}] \"{0}\"")
    @ValueSource(strings = {"", "   ", "TRUE_POSITIVE, 0.9", "} reversed {", "{\"verdict\":\"BENIGN\",", "{'verdict':'BENIGN'}"})
    @DisplayName("Answers that are not JSON or not valid JSON give NEEDS_REVIEW and keep the raw text")
    void nonJsonAnswersGiveNeedsReview(String text) {
        TriageVerdict v = verdictOf(text);

        assertEquals(Verdict.NEEDS_REVIEW, v.verdict());
        assertEquals(0.0, v.confidence());
        assertTrue(v.reasoning().startsWith("The model did not return a JSON verdict")
                || v.reasoning().startsWith("The model's verdict is not valid JSON"), v.reasoning());
        assertTrue(v.reasoning().endsWith(text.strip()), "the raw answer is shown to the analyst");
        assertEquals(TRACE, v.toolTrace());
    }

    @Test
    @DisplayName("triage() end to end: a fenced verdict is accepted; hitting the step limit gives NEEDS_REVIEW")
    void triageEndToEnd() {
        MockLlmClient good = new MockLlmClient(
                LlmReply.withToolCalls(new ToolCall("1", CountByTool.NAME, "{\"field\":\"user\",\"srcIp\":\"203.0.113.7\"}")),
                LlmReply.text("```json\n{\"verdict\":\"tp\",\"confidence\":92,\"reasoning\":\"login after failures\"}\n```"));
        TriageVerdict ok = new SocAgent(good, tools, 6).triage(sshCase);
        assertEquals(Verdict.TRUE_POSITIVE, ok.verdict());
        assertEquals(0.92, ok.confidence(), 1e-9);
        assertEquals(1, ok.toolTrace().size());

        MockLlmClient looping = new MockLlmClient(
                LlmReply.withToolCalls(new ToolCall("1", CountByTool.NAME, "{\"field\":\"srcIp\"}")),
                LlmReply.text("{\"verdict\":\"TRUE_POSITIVE\",\"confidence\":0.99,\"reasoning\":\"sure\"}"));
        TriageVerdict cut = new SocAgent(looping, tools, 1).triage(sshCase);
        assertEquals(Verdict.NEEDS_REVIEW, cut.verdict(), "a verdict given only after the step limit is not trusted");
        assertEquals(0.0, cut.confidence());
        assertTrue(cut.reasoning().startsWith("The step limit was reached before a verdict."), cut.reasoning());
        assertEquals(1, cut.toolTrace().size());
    }

    // ---- response plan (C23) -------------------------------------------------------------------

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(strings = {"1. Block 203.0.113.7", "1) Block 203.0.113.7", "10. Block 203.0.113.7", "- Block 203.0.113.7",
            "* Block 203.0.113.7", "• Block 203.0.113.7", "   2.   Block 203.0.113.7   "})
    @DisplayName("Numbered and bulleted lines are accepted as steps when the answer is not JSON")
    void listLinesAreSteps(String line) {
        assertEquals(List.of("Block 203.0.113.7"), SocAgent.parseSteps("Plan:\n" + line + "\nGood luck."));
    }

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(strings = {"1.Block the IP", "3.5 GB were sent out", "**Containment**", "-", "1.", "- ", "Step one: block",
            "#1 block", "a) block"})
    @DisplayName("Lines that only look like list items are not steps")
    void nonListLinesAreIgnored(String line) {
        assertEquals(List.of(), SocAgent.parseSteps(line));
    }

    @Test
    @DisplayName("JSON steps may be plain strings; blank actions are dropped and the reason is appended")
    void jsonStepsAsStringsOrObjects() {
        assertEquals(List.of("Isolate web01", "Reset deploy - it logged in from the attacker"),
                SocAgent.parseSteps("{\"steps\":[\"Isolate web01\",{\"action\":\"  Reset deploy \",\"reason\":\" it logged in from the attacker \"},"
                        + "{\"action\":\"\",\"reason\":\"orphan reason\"},\"   \"]}"));
    }

    @Test
    @DisplayName("JSON without usable steps, or broken JSON, falls back to the list lines")
    void brokenOrEmptyJsonFallsBackToLines() {
        assertEquals(List.of("Block the IP"), SocAgent.parseSteps("{\"steps\":[]}\n1. Block the IP"));
        assertEquals(List.of("Block the IP"), SocAgent.parseSteps("{\"plan\":\"x\"}\n- Block the IP"));
        assertEquals(List.of("Block {the} IP"), SocAgent.parseSteps("{steps: oops\n- Block {the} IP"));
    }

    @ParameterizedTest(name = "{0} steps")
    @ValueSource(ints = {1, 9, 10, 11, 25})
    @DisplayName("At most 10 steps are kept, from JSON or from a list")
    void stepsAreCappedAtTen(int count) {
        String json = "{\"steps\":[" + String.join(",", IntStream.rangeClosed(1, count).mapToObj(i -> "\"s" + i + "\"").toList()) + "]}";
        String list = String.join("\n", IntStream.rangeClosed(1, count).mapToObj(i -> i + ". s" + i).toList());
        int expected = Math.min(count, SocAgent.MAX_RESPONSE_STEPS);

        List<String> fromJson = SocAgent.parseSteps(json);
        List<String> fromList = SocAgent.parseSteps(list);

        assertEquals(expected, fromJson.size());
        assertEquals(expected, fromList.size());
        assertEquals("s1", fromJson.get(0));
        assertEquals("s" + expected, fromList.get(expected - 1), "the first steps are kept, in order");
    }

    // ---- ATT&CK suggestions (C22) ---------------------------------------------------------------

    static Stream<Arguments> techniqueTexts() {
        return Stream.of(
                Arguments.of("T9999 and T0000.000 look right", List.of("T9999", "T0000.000")),
                Arguments.of("t1110.001, T1110.001 again, T1110", List.of("T1110.001", "T1110")),
                Arguments.of("T1110.1 is malformed", List.of("T1110")),
                Arguments.of("T12345 and XT1110 and T111 are not IDs", List.of()),
                Arguments.of("T1001 T1002 T1003 T1004 T1005 T1006 T1007 T1008 T1009 T1010",
                        List.of("T1001", "T1002", "T1003", "T1004", "T1005", "T1006", "T1007", "T1008")),
                Arguments.of("", List.of()));
    }

    @ParameterizedTest(name = "[{index}] \"{0}\"")
    @MethodSource("techniqueTexts")
    @DisplayName("Technique IDs are read by format only (invented ones included), de-duplicated and capped at 8")
    void techniqueIdsAreReadByFormat(String text, List<String> expected) {
        assertEquals(expected, SocAgent.parseTechniqueIds(text));
    }

    @Test
    @DisplayName("Invented technique IDs from the agent are rejected by AttackMapper, real ones are added")
    void inventedTechniqueIdsAreRejectedDownstream() {
        MockLlmClient llm = new MockLlmClient(LlmReply.text("{\"techniques\":[\"T9999.999\",\"T1548.003\",\"T0000\"]}"));
        SocAgent agent = new SocAgent(llm, tools, 6);

        List<String> suggested = agent.suggestTechniques(sshCase);
        MappingResult mapped = AttackMapper.loadBundled().map(sshCase, true, c -> suggested);

        assertEquals(List.of("T9999.999", "T1548.003", "T0000"), suggested, "the agent does not filter");
        assertTrue(mapped.rejected().containsAll(List.of("T9999.999", "T0000")), mapped.rejected().toString());
        assertTrue(mapped.fromAgent().contains("T1548.003"), mapped.fromAgent().toString());
        assertTrue(mapped.techniques().stream().noneMatch(t -> t.id().startsWith("T9999") || t.id().equals("T0000")));
    }
}
