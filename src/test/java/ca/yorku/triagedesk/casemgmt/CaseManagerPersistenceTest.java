package ca.yorku.triagedesk.casemgmt;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.AttackTechnique;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.Ioc;
import ca.yorku.triagedesk.domain.ResponsePlan;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import ca.yorku.triagedesk.domain.TriageVerdict;
import ca.yorku.triagedesk.domain.Verdict;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Saving and loading cases, damaged case files, and invalid case IDs / actions. */
class CaseManagerPersistenceTest {

    private static final Instant T0 = Instant.parse("2026-10-28T09:00:00Z");
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-30T12:00:00Z"), ZoneOffset.UTC);

    @TempDir
    Path dataDir;

    private CaseManager manager;

    @BeforeEach
    void setUp() {
        manager = new CaseManager(dataDir, CLOCK);
    }

    private static Finding finding(String id, String ip, long seconds) {
        SecurityEvent e = SecurityEvent.builder(id, "batch-1", T0.plusSeconds(seconds))
                .source("auth").host("web01").user("root").srcIp(ip).category(SecurityEvent.AUTH_FAILURE)
                .attribute("port", "22").build();
        return new Finding("brute_force", "Brute force from " + ip, Severity.HIGH, ip, "web01", "root",
                List.of("T1110.001"), null, null, List.of(e));
    }

    private CaseManager reload() {
        CaseManager reloaded = new CaseManager(dataDir, CLOCK);
        reloaded.load();
        return reloaded;
    }

    private Path casesDir() {
        return dataDir.resolve("cases");
    }

    // ---- round trip ----

    @Test
    @DisplayName("Everything recorded on a case (state, notes, history, AI results, plan progress) survives a restart")
    void fullCaseSurvivesARestart() {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0), finding("e2", "198.51.100.23", 0)));
        manager.applyAction("CASE-0001", CaseActions.START, null);
        manager.addNote("CASE-0001", "Asked the server owner");
        manager.recordIocs("CASE-0001", List.of(new Ioc(Ioc.IP, "203.0.113.7", 90, "AbuseIPDB: 90")));
        manager.recordTechniques("CASE-0001", List.of(new AttackTechnique("T1110.001", "Password Guessing", "Credential Access")));
        manager.recordVerdict("CASE-0001", new TriageVerdict(Verdict.TRUE_POSITIVE, 0.85, "many failures", List.of("count_by")));
        manager.recordResponsePlan("CASE-0001", new ResponsePlan(List.of("Block IP", "Reset password", "Review keys")));
        manager.markStepDone("CASE-0001", 2);
        manager.applyAction("CASE-0001", CaseActions.ESCALATE, "possible compromise");
        manager.applyAction("CASE-0002", CaseActions.CLOSE, "false positive", "pen test");

        CaseManager reloaded = reload();

        assertEquals(List.of(), reloaded.getWarnings());
        assertEquals(manager.listCases().stream().map(Case::snapshot).toList(),
                reloaded.listCases().stream().map(Case::snapshot).toList());
        Case escalated = reloaded.getCase("CASE-0001");
        assertEquals(EscalatedState.NAME, escalated.getState().name());
        assertEquals(1, escalated.getNotes().size());
        assertTrue(escalated.getNotes().get(0).endsWith("Asked the server owner"));
        assertTrue(escalated.getResponsePlan().isDone(1));
        assertEquals(List.of(false, true, false), escalated.getResponsePlan().getDone());
        assertEquals(manager.getCase("CASE-0001").getHistory(), escalated.getHistory());
        Case closed = reloaded.getCase("CASE-0002");
        assertTrue(closed.isClosed());
        assertEquals(Verdict.FALSE_POSITIVE, closed.getResolution());
        assertEquals(reloaded.countByState(), manager.countByState());
    }

    @Test
    @DisplayName("Restored cases keep working: the restored state enforces its transitions and changes are saved again")
    void restoredCasesAcceptFurtherActions() {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        manager.applyAction("CASE-0001", CaseActions.START, null);
        manager.applyAction("CASE-0001", CaseActions.ESCALATE, "L2");

        CaseManager reloaded = reload();
        assertThrows(InvalidTransitionException.class,
                () -> reloaded.applyAction("CASE-0001", CaseActions.START, null));
        reloaded.applyAction("CASE-0001", CaseActions.CLOSE, "tp", "contained");

        Case again = reload().getCase("CASE-0001");
        assertTrue(again.isClosed());
        assertEquals(Verdict.TRUE_POSITIVE, again.getResolution());
    }

    @Test
    @DisplayName("load() with no cases directory gives an empty queue, and load() replaces what was in memory")
    void loadReplacesMemory() throws IOException {
        manager.load();
        assertEquals(List.of(), manager.listCases());
        assertEquals(List.of(), manager.getWarnings());

        manager.createCases(List.of(finding("e1", "203.0.113.7", 0), finding("e2", "198.51.100.23", 0)));
        Files.delete(casesDir().resolve("CASE-0001.json"));
        manager.load();

        assertEquals(List.of("CASE-0002"), manager.listCases().stream().map(Case::getId).toList());
        assertEquals("CASE-0003", manager.createCases(List.of(finding("e3", "192.0.2.1", 0))).get(0).getId(),
                "IDs continue after the highest saved number");
    }

    @Test
    @DisplayName("A left-over temporary file from an interrupted save is ignored")
    void temporaryFilesAreIgnored() throws IOException {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        Files.writeString(casesDir().resolve("CASE-0002.json.tmp"), "{ half written");

        CaseManager reloaded = reload();

        assertEquals(1, reloaded.listCases().size());
        assertEquals(List.of(), reloaded.getWarnings());
    }

    // ---- damaged files ----

    static Stream<Arguments> corruptFiles() {
        String finding = "{\"detector\":\"d\",\"title\":\"t\",\"severity\":\"LOW\",\"srcIp\":\"192.0.2.1\","
                + "\"events\":[{\"id\":\"x1\",\"batchId\":\"b\",\"timestamp\":\"2026-10-28T09:00:00Z\"}]}";
        String header = "\"id\":\"CASE-0009\",\"title\":\"t\",\"createdAt\":\"2026-10-28T09:00:00Z\"";
        return Stream.of(
                Arguments.of("empty file", ""),
                Arguments.of("not JSON", "{ broken"),
                Arguments.of("JSON null", "null"),
                Arguments.of("JSON array", "[1, 2]"),
                Arguments.of("no id", "{\"title\":\"t\",\"createdAt\":\"2026-10-28T09:00:00Z\",\"findings\":[" + finding + "]}"),
                Arguments.of("no findings", "{" + header + "}"),
                Arguments.of("empty findings", "{" + header + ",\"findings\":[]}"),
                Arguments.of("null finding", "{" + header + ",\"findings\":[null]}"),
                Arguments.of("finding without events",
                        "{" + header + ",\"findings\":[{\"detector\":\"d\",\"title\":\"t\",\"severity\":\"LOW\"}]}"),
                Arguments.of("unknown severity", "{" + header + ",\"severity\":\"HUGE\",\"findings\":[" + finding + "]}"),
                Arguments.of("bad confidence", "{" + header + ",\"findings\":[" + finding + "],"
                        + "\"verdict\":{\"verdict\":\"BENIGN\",\"confidence\":7}}"),
                Arguments.of("blank response step", "{" + header + ",\"findings\":[" + finding + "],"
                        + "\"responseSteps\":[\" \"]}"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("corruptFiles")
    @DisplayName("A damaged case file is skipped with a warning naming it; the other cases load and keep working")
    void corruptCaseFileGivesAWarningNotACrash(String description, String content) throws IOException {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        Files.writeString(casesDir().resolve("CASE-0009.json"), content);

        CaseManager reloaded = new CaseManager(dataDir, CLOCK);
        assertDoesNotThrow(reloaded::load);

        assertEquals(List.of("CASE-0001"), reloaded.listCases().stream().map(Case::getId).toList());
        assertEquals(1, reloaded.getWarnings().size(), reloaded.getWarnings().toString());
        assertTrue(reloaded.getWarnings().get(0).startsWith("Could not read CASE-0009.json"),
                reloaded.getWarnings().get(0));
        // The queue still works after the bad file was skipped
        List<Case> created = assertDoesNotThrow(() -> reloaded.createCases(List.of(
                finding("e2", "192.0.2.1", 0), finding("e3", "203.0.113.7", 60))));
        assertEquals(2, created.size());
        assertEquals(2, reloaded.getCase("CASE-0001").getFindings().size());
    }

    @Test
    @DisplayName("An unknown state name in a saved case restores it as NEW instead of failing")
    void unknownSavedStateLoadsAsNew() throws IOException {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        Path file = casesDir().resolve("CASE-0001.json");
        Files.writeString(file, Files.readString(file).replace("\"NEW\"", "\"ARCHIVED\""));

        CaseManager reloaded = reload();

        assertEquals(NewState.NAME, reloaded.getCase("CASE-0001").getState().name());
        assertEquals(List.of(), reloaded.getWarnings());
    }

    // ---- invalid IDs and actions ----

    static Stream<Arguments> operationsOnACase() {
        return Stream.of(
                Arguments.of("applyAction", (Consumer<CaseManager>) m -> m.applyAction("CASE-0042", "start", null)),
                Arguments.of("applyAction/close", (Consumer<CaseManager>) m -> m.applyAction("CASE-0042", "close", "tp", "x")),
                Arguments.of("addNote", (Consumer<CaseManager>) m -> m.addNote("CASE-0042", "note")),
                Arguments.of("recordVerdict", (Consumer<CaseManager>) m ->
                        m.recordVerdict("CASE-0042", TriageVerdict.needsReview("x", List.of()))),
                Arguments.of("recordIocs", (Consumer<CaseManager>) m -> m.recordIocs("CASE-0042", List.of())),
                Arguments.of("recordTechniques", (Consumer<CaseManager>) m -> m.recordTechniques("CASE-0042", List.of())),
                Arguments.of("recordResponsePlan", (Consumer<CaseManager>) m ->
                        m.recordResponsePlan("CASE-0042", new ResponsePlan(List.of("a")))),
                Arguments.of("markStepDone", (Consumer<CaseManager>) m -> m.markStepDone("CASE-0042", 1)),
                Arguments.of("getCase", (Consumer<CaseManager>) m -> m.getCase("CASE-0042")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("operationsOnACase")
    @DisplayName("Every operation on an unknown case ID fails with a message naming the ID and writes no file")
    void unknownCaseIdIsRejectedEverywhere(String operation, Consumer<CaseManager> call) {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> call.accept(manager));

        assertEquals("No case with ID CASE-0042", ex.getMessage());
        assertTrue(Files.notExists(casesDir().resolve("CASE-0042.json")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "CASE-", "CASE-1", "0001", "CASE-0001x"})
    @DisplayName("Malformed case IDs are unknown; only exact IDs (any case, surrounding spaces) match")
    void malformedCaseIds(String id) {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));

        assertThrows(IllegalArgumentException.class, () -> manager.getCase(id));
        assertEquals("CASE-0001", manager.getCase("\tcase-0001 ").getId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"archive", "delete", "investigate"})
    @DisplayName("An unknown action lists the valid actions and leaves the case and its file unchanged")
    void unknownActionIsRejected(String action) throws IOException {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        String savedBefore = Files.readString(casesDir().resolve("CASE-0001.json"));

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> manager.applyAction("CASE-0001", action, "x"));

        assertEquals("Unknown action '" + action + "'. Use one of: start, escalate, close, reopen", ex.getMessage());
        assertEquals(NewState.NAME, manager.getCase("CASE-0001").getState().name());
        assertEquals(savedBefore, Files.readString(casesDir().resolve("CASE-0001.json")));
    }

    @Test
    @DisplayName("A null action is rejected as unknown; action names ignore case and surrounding spaces")
    void actionNamesAreNormalised() {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));

        assertThrows(IllegalArgumentException.class, () -> manager.applyAction("CASE-0001", null, "x"));
        assertEquals(InvestigatingState.NAME, manager.applyAction("CASE-0001", "  START ", null).getState().name());
        assertEquals(EscalatedState.NAME, manager.applyAction("CASE-0001", "Escalate", "L2").getState().name());
    }

    @Test
    @DisplayName("A refused transition through the manager is not saved")
    void refusedTransitionIsNotSaved() throws IOException {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        Path file = casesDir().resolve("CASE-0001.json");
        String savedBefore = Files.readString(file);

        assertThrows(InvalidTransitionException.class, () -> manager.applyAction("CASE-0001", CaseActions.REOPEN, null));
        assertThrows(IllegalArgumentException.class,
                () -> manager.applyAction("CASE-0001", CaseActions.CLOSE, "benign", " "));

        assertEquals(savedBefore, Files.readString(file));
        assertNull(reload().getCase("CASE-0001").getResolution());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 4})
    @DisplayName("markStepDone outside 1..steps is rejected and the plan is unchanged")
    void markStepDoneOutOfRange(int step) {
        manager.createCases(List.of(finding("e1", "203.0.113.7", 0)));
        assertThrows(IllegalStateException.class, () -> manager.markStepDone("CASE-0001", 1), "no plan yet");
        manager.recordResponsePlan("CASE-0001", new ResponsePlan(List.of("a", "b", "c")));
        int historyBefore = manager.getCase("CASE-0001").getHistory().size();

        assertThrows(IndexOutOfBoundsException.class, () -> manager.markStepDone("CASE-0001", step));

        assertEquals(List.of(false, false, false), manager.getCase("CASE-0001").getResponsePlan().getDone());
        assertEquals(historyBefore, manager.getCase("CASE-0001").getHistory().size());
    }
}
