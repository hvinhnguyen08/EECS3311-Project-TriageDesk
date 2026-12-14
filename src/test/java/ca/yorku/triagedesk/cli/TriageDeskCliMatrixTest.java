package ca.yorku.triagedesk.cli;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.cli.CliHarness.Run;
import ca.yorku.triagedesk.config.AppConfig;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Exit codes, error messages, help and --data-dir isolation for every CLI command. All runs
 * use the offline mock LLM and no threat-intel keys (see {@link CliHarness}).
 */
class TriageDeskCliMatrixTest {

    private static final String[] ALL_SAMPLES = {"samples/alerts.json", "samples/auth.log", "samples/access.log"};

    @TempDir
    Path dataDir;

    private CliHarness cli() {
        return new CliHarness(dataDir);
    }

    /** Imports the given samples and runs the detectors (auth.log alone gives CASE-0001, the SSH case). */
    private CliHarness withCases(String... files) {
        CliHarness cli = cli();
        Run imported = cli.run(concat("import", files));
        assertEquals(0, imported.exitCode(), imported.both());
        Run detected = cli.run("detect");
        assertEquals(0, detected.exitCode(), detected.both());
        return cli;
    }

    private static String[] concat(String first, String... rest) {
        List<String> all = new ArrayList<>(List.of(first));
        all.addAll(List.of(rest));
        return all.toArray(String[]::new);
    }

    /** Exit code 1 and exactly one "Error: ..." line on stderr. */
    private static void assertOneLineError(Run r, String expected) {
        assertAll(
                () -> assertEquals(1, r.exitCode(), r.both()),
                () -> assertEquals(1, r.err().strip().lines().count(), "one line on stderr: " + r.both()),
                () -> assertEquals(expected, r.err().strip(), r.both()));
    }

    private static void assertState(CliHarness cli, String caseId, String state) {
        Run shown = cli.run("show", caseId);
        assertTrue(shown.out().startsWith(caseId + "  [" + state + "]"), shown.both());
    }

    // ---- help and usage -------------------------------------------------------------------

    /** A configuration supplier that fails the test if the CLI loads its configuration. */
    private static Supplier<AppConfig> forbiddenConfig(AtomicInteger calls) {
        return () -> {
            calls.incrementAndGet();
            throw new AssertionError("configuration must not be loaded");
        };
    }

    @Test
    @DisplayName("No subcommand, --help and --version print to stdout, exit 0 and never load the configuration")
    void helpAndVersionDoNotLoadConfiguration() {
        AtomicInteger calls = new AtomicInteger();

        Run bare = CliHarness.runRaw(forbiddenConfig(calls));
        Run help = CliHarness.runRaw(forbiddenConfig(calls), "--help");
        Run version = CliHarness.runRaw(forbiddenConfig(calls), "--version");

        assertAll(
                () -> assertEquals(0, bare.exitCode(), bare.both()),
                () -> assertTrue(bare.out().startsWith("Usage: triagedesk"), bare.both()),
                () -> assertEquals(0, help.exitCode(), help.both()),
                () -> assertEquals(bare.out(), help.out(), "bare command prints the same usage as --help"),
                () -> assertEquals(0, version.exitCode()),
                () -> assertEquals("TriageDesk 0.1.0", version.out().strip()),
                () -> assertEquals("", help.err() + version.err() + bare.err()),
                () -> assertEquals(0, calls.get(), "no .env or provider is touched for help"));
    }

    @Test
    @DisplayName("The top-level usage lists every command documented in the README")
    void usageListsEveryCommand() {
        String usage = CliHarness.runRaw(() -> AppConfig.load(null, Map.of()), "--help").out();
        for (String command : List.of("import", "detect", "cases", "show", "status", "note", "enrich", "map",
                "respond", "done", "report", "triage", "summarize", "ask", "stats")) {
            assertTrue(usage.matches("(?s).*\\n\\s+" + command + "\\s.*"), "usage lists " + command + ":\n" + usage);
        }
        assertTrue(usage.contains("-d, --data-dir=DIR"), usage);
    }

    @ParameterizedTest(name = "triagedesk {0} --help")
    @ValueSource(strings = {"import", "detect", "cases", "show", "status", "note", "enrich", "map", "respond",
            "done", "report", "triage", "summarize", "ask", "stats"})
    @DisplayName("Every command has its own --help (README: 'triagedesk COMMAND --help describes every option')")
    void everyCommandHasHelp(String command) {
        AtomicInteger calls = new AtomicInteger();
        Run r = CliHarness.runRaw(forbiddenConfig(calls), command, "--help");
        assertAll(
                () -> assertEquals(0, r.exitCode(), r.both()),
                () -> assertTrue(r.out().startsWith("Usage: triagedesk " + command), r.both()),
                () -> assertEquals(0, calls.get(), "help does not load the configuration"));
    }

    @Test
    @DisplayName("status --help documents the -m/--comment and --as options")
    void statusHelpDescribesOptions() {
        String help = CliHarness.runRaw(() -> AppConfig.load(null, Map.of()), "status", "--help").out();
        assertAll(
                () -> assertTrue(help.contains("-m, --comment=TEXT"), help),
                () -> assertTrue(help.contains("--as=RESOLUTION"), help),
                () -> assertTrue(help.contains("start, escalate, close or reopen"), help));
    }

    static Stream<Arguments> usageErrors() {
        return Stream.of(
                Arguments.of(List.of("explode"), "Unmatched argument at index"),
                Arguments.of(List.of("--bogus"), "Unknown option: '--bogus'"),
                Arguments.of(List.of("import"), "Missing required parameter: 'FILE'"),
                Arguments.of(List.of("show"), "Missing required parameter: 'CASE_ID'"),
                Arguments.of(List.of("status", "CASE-0001"), "Missing required parameter: 'ACTION'"),
                Arguments.of(List.of("note", "CASE-0001"), "Missing required parameter: 'TEXT'"),
                Arguments.of(List.of("ask"), "Missing required parameter: 'QUESTION'"),
                Arguments.of(List.of("done", "CASE-0001", "one"), "Invalid value for positional parameter at index 1"),
                Arguments.of(List.of("cases", "extra"), "Unmatched argument at index"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("usageErrors")
    @DisplayName("Malformed command lines exit with picocli's usage-error code 2 and say what is wrong")
    void malformedCommandLinesAreUsageErrors(List<String> args, String message) {
        AtomicInteger calls = new AtomicInteger();
        Run r = CliHarness.runRaw(forbiddenConfig(calls), args.toArray(String[]::new));
        assertAll(
                () -> assertEquals(2, r.exitCode(), r.both()),
                () -> assertTrue(r.err().contains(message), r.both()),
                () -> assertEquals("", r.out()),
                () -> assertEquals(0, calls.get(), "nothing runs for a malformed command line"));
    }

    // ---- unknown case IDs -------------------------------------------------------------------

    static Stream<Arguments> caseCommands() {
        return Stream.of(
                Arguments.of(List.of("show", "CASE-0042")),
                Arguments.of(List.of("status", "CASE-0042", "start")),
                Arguments.of(List.of("note", "CASE-0042", "hello")),
                Arguments.of(List.of("enrich", "CASE-0042")),
                Arguments.of(List.of("map", "CASE-0042")),
                Arguments.of(List.of("triage", "CASE-0042")),
                Arguments.of(List.of("respond", "CASE-0042")),
                Arguments.of(List.of("done", "CASE-0042", "1")),
                Arguments.of(List.of("report", "CASE-0042", "-o", "unused.md")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("caseCommands")
    @DisplayName("Every command that takes a case ID rejects an unknown ID with exit 1 and one Error line")
    void unknownCaseIdIsOneLineError(List<String> args) {
        CliHarness cli = withCases("samples/auth.log");
        List<String> withOutput = new ArrayList<>(args);
        if (args.get(0).equals("report")) {
            withOutput.set(3, dataDir.resolve("unused.md").toString());
        }

        Run r = cli.run(withOutput.toArray(String[]::new));

        assertOneLineError(r, "Error: No case with ID CASE-0042");
        assertFalse(Files.exists(dataDir.resolve("unused.md")), "no report for an unknown case");
        assertFalse(Files.exists(dataDir.resolve("cases/CASE-0042.json")), "no case file is created");
    }

    @Test
    @DisplayName("Case IDs are case-insensitive and ignore surrounding blanks")
    void caseIdsAreNormalised() {
        CliHarness cli = withCases("samples/auth.log");
        assertAll(
                () -> assertTrue(cli.run("show", " case-0001 ").out().startsWith("CASE-0001  [NEW]")),
                () -> assertEquals("CASE-0001 is now INVESTIGATING.", cli.run("status", "Case-0001", "START").out().strip()));
    }

    // ---- status: invalid actions and missing input ------------------------------------------

    @ParameterizedTest(name = "status CASE-0001 {0} -> {1}")
    @CsvSource(delimiter = '|', value = {
        "fly                         | Error: Unknown action 'fly'. Use one of: start, escalate, close, reopen",
        "escalate -m reason          | Error: Cannot escalate a case that is NEW. Allowed: start, close",
        "reopen                      | Error: Cannot reopen a case that is NEW. Allowed: start, close",
        "close                       | Error: Close the case as true_positive, false_positive or benign",
        "close -m done               | Error: Close the case as true_positive, false_positive or benign",
        "close --as maybe -m done    | Error: Close the case as true_positive, false_positive or benign (got: maybe)",
        "close --as needs_review -m x | Error: Close the case as true_positive, false_positive or benign (got: needs_review)",
        "close --as tp               | Error: A comment is required to close a case",
    })
    @DisplayName("Invalid or incomplete status changes on a NEW case are refused and leave it NEW")
    void refusedStatusChangesLeaveCaseUnchanged(String action, String expected) {
        CliHarness cli = withCases("samples/auth.log");
        Run r = cli.run(concat("status", concat("CASE-0001", action.split(" "))));

        assertOneLineError(r, expected);
        assertState(cli, "CASE-0001", "NEW");
        assertFalse(cli.run("show", "CASE-0001").out().contains("Closed as"));
    }

    @Test
    @DisplayName("A blank close comment counts as missing")
    void blankCloseCommentIsRefused() {
        CliHarness cli = withCases("samples/auth.log");
        assertOneLineError(cli.run("status", "CASE-0001", "close", "--as", "benign", "-m", "   "),
                "Error: A comment is required to close a case");
        assertState(cli, "CASE-0001", "NEW");
    }

    @Test
    @DisplayName("Escalating needs a reason, and an ESCALATED case only allows close")
    void escalateNeedsReasonAndEscalatedOnlyCloses() {
        CliHarness cli = withCases("samples/auth.log");
        cli.run("status", "CASE-0001", "start");

        assertOneLineError(cli.run("status", "CASE-0001", "escalate"), "Error: A reason is required to escalate a case");
        assertState(cli, "CASE-0001", "INVESTIGATING");

        assertEquals("CASE-0001 is now ESCALATED.", cli.run("status", "CASE-0001", "escalate", "-m", "deploy owned").out().strip());
        assertOneLineError(cli.run("status", "CASE-0001", "start"), "Error: Cannot start investigating a case that is ESCALATED. Allowed: close");
        assertOneLineError(cli.run("status", "CASE-0001", "escalate", "-m", "again"),
                "Error: Cannot escalate a case that is ESCALATED. Allowed: close");
        assertOneLineError(cli.run("status", "CASE-0001", "reopen"), "Error: Cannot reopen a case that is ESCALATED. Allowed: close");
        assertTrue(cli.run("show", "CASE-0001").out().contains("Allowed actions: close"));
    }

    @ParameterizedTest(name = "--as {0} -> {1}")
    @CsvSource({
        "tp,             TRUE_POSITIVE",
        "fp,             FALSE_POSITIVE",
        "true_positive,  TRUE_POSITIVE",
        "False-Positive, FALSE_POSITIVE",
        "BENIGN,         BENIGN",
        "'true positive', TRUE_POSITIVE",
    })
    @DisplayName("close accepts the documented resolutions and their short and lenient forms")
    void closeAcceptsResolutionForms(String resolution, String stored) {
        CliHarness cli = withCases("samples/auth.log");
        Run closed = cli.run("status", "CASE-0001", "close", "--as", resolution, "-m", "Handled");

        assertEquals(0, closed.exitCode(), closed.both());
        assertEquals("CASE-0001 is now CLOSED.", closed.out().strip());
        Run shown = cli.run("show", "CASE-0001");
        assertAll(
                () -> assertTrue(shown.out().contains("Closed as: " + stored), shown.out()),
                () -> assertTrue(shown.out().contains("Allowed actions: reopen")),
                () -> assertTrue(shown.out().contains("Closed as " + stored + ": Handled"), "history keeps the comment"));
    }

    @Test
    @DisplayName("Reopening a closed case moves it to INVESTIGATING and allows escalate and close again")
    void reopenClosedCase() {
        CliHarness cli = withCases("samples/auth.log");
        cli.run("status", "CASE-0001", "close", "--as", "fp", "-m", "Pentest");
        assertOneLineError(cli.run("status", "CASE-0001", "start"), "Error: Cannot start investigating a case that is CLOSED. Allowed: reopen");

        assertEquals("CASE-0001 is now INVESTIGATING.", cli.run("status", "CASE-0001", "reopen").out().strip());
        assertTrue(cli.run("show", "CASE-0001").out().contains("Allowed actions: escalate, close"));
    }

    // ---- note ------------------------------------------------------------------------------

    @Test
    @DisplayName("note joins its words, counts notes, and refuses a blank note")
    void noteJoinsWordsAndRejectsBlank() {
        CliHarness cli = withCases("samples/auth.log");
        assertEquals("Note added to CASE-0001 (1 notes).", cli.run("note", "CASE-0001", "first", "note").out().strip());
        assertEquals("Note added to CASE-0001 (2 notes).", cli.run("note", "CASE-0001", "second").out().strip());
        assertOneLineError(cli.run("note", "CASE-0001", "   "), "Error: A note cannot be empty");

        Run shown = cli.run("show", "CASE-0001");
        assertTrue(shown.out().contains("Notes (2):"), shown.out());
        assertTrue(shown.out().contains("first note"));
    }

    // ---- import ----------------------------------------------------------------------------

    @Test
    @DisplayName("import reports missing files, folders and unsupported formats, continues with the rest, and exits 1")
    void importErrorsAndPartialSuccess() throws Exception {
        Path folder = Files.createDirectory(dataDir.resolve("a-folder"));
        Path empty = Files.writeString(dataDir.resolve("empty.log"), "");

        Run r = cli().run("import", "samples/nope.log", folder.toString(), "samples/errors/unsupported-format.txt",
                "samples/auth.log", empty.toString());

        List<String> errors = r.err().strip().lines().toList();
        assertAll(
                () -> assertEquals(1, r.exitCode(), r.both()),
                () -> assertEquals(4, errors.size(), "one line per failed file: " + r.both()),
                () -> assertEquals("Error: File not found: " + Path.of("samples/nope.log"), errors.get(0)),
                () -> assertEquals("Error: File not found: " + folder, errors.get(1)),
                () -> assertEquals("Error: " + Path.of("samples/errors/unsupported-format.txt") + ": Unsupported file format",
                        errors.get(2)),
                () -> assertTrue(errors.get(3).startsWith("Error: "), errors.get(3)),
                () -> assertEquals("Imported 35 events from auth.log (auth format), skipped 0 unreadable lines",
                        r.out().strip()));
        assertTrue(cli().run("stats").out().contains("Imported files: auth.log"), "only the good file was stored");
    }

    @Test
    @DisplayName("Malformed lines are skipped and counted, not fatal")
    void importCountsSkippedLines() {
        Run r = cli().run("import", "samples/errors/alerts-with-bad-lines.json");
        assertEquals(0, r.exitCode(), r.both());
        assertEquals("Imported 2 events from alerts-with-bad-lines.json (wazuh format), skipped 3 unreadable lines",
                r.out().strip());
    }

    @Test
    @DisplayName("Importing the same file again replaces its events instead of doubling them")
    void reimportReplacesEvents() {
        CliHarness cli = cli();
        cli.run("import", "samples/auth.log");
        cli.run("import", "samples/auth.log");
        Run stats = cli.run("stats");
        assertTrue(stats.out().contains("Total events:   35"), stats.out());
        assertTrue(stats.out().contains("Imported files: auth.log\n") || stats.out().contains("Imported files: auth.log\r\n"),
                stats.out());
    }

    // ---- commands that need data or earlier steps ------------------------------------------

    @Test
    @DisplayName("Commands that need imported data say so, with exit 1, on an empty data folder")
    void emptyDataFolderErrors() {
        CliHarness cli = cli();
        assertAll(
                () -> assertOneLineError(cli.run("detect"), "Error: Import a file first"),
                () -> assertOneLineError(cli.run("ask", "anything?"), "Error: Import a file first"),
                () -> assertOneLineError(cli.run("summarize", "auth.log"),
                        "Error: No imported file named 'auth.log'. Imported files: none"),
                () -> assertEquals("No cases yet. Import files, then run: triagedesk detect", cli.run("cases").out().strip()),
                () -> assertEquals("No data. Import a file to begin.", cli.run("stats").out().strip()));
    }

    @Test
    @DisplayName("ask rejects a blank question without calling the agent")
    void askRejectsBlankQuestion() {
        CliHarness cli = withCases("samples/auth.log");
        Run r = cli.run("ask", "  ");
        assertOneLineError(r, "Error: Type a question");
        assertFalse(r.out().contains("Model calls"), r.both());
    }

    @Test
    @DisplayName("respond and done refuse to run before their prerequisite step, and done checks the step range")
    void respondAndDonePrerequisites() {
        CliHarness cli = withCases("samples/auth.log");
        assertOneLineError(cli.run("respond", "CASE-0001"), "Error: Run AI Triage first: CASE-0001 has no verdict yet");
        assertOneLineError(cli.run("done", "CASE-0001", "1"),
                "Error: CASE-0001 has no response plan yet; generate one first");

        cli.run("triage", "CASE-0001");
        assertEquals(0, cli.run("respond", "CASE-0001").exitCode());
        for (String step : List.of("0", "-1", "2")) {
            Run r = cli.run("done", "CASE-0001", step);
            assertEquals(1, r.exitCode(), r.both());
            assertTrue(r.err().startsWith("Error: No step " + step + ";"), r.both());
        }
        assertTrue(cli.run("show", "CASE-0001").out().contains("1. [ ] Offline mode"), "plan unchanged by bad steps");
    }

    @Test
    @DisplayName("A closed case cannot be triaged until it is reopened")
    void triageOfClosedCaseIsRefused() {
        CliHarness cli = withCases("samples/auth.log");
        cli.run("status", "CASE-0001", "close", "--as", "benign", "-m", "Admin test");

        Run r = cli.run("triage", "CASE-0001");
        assertOneLineError(r, "Error: CASE-0001 is closed; reopen it before running AI triage");
        assertTrue(cli.run("show", "CASE-0001").out().contains("AI verdict: not triaged yet"));
    }

    @Test
    @DisplayName("A report that cannot be written (the target is a folder) is an Error with exit 1")
    void unwritableReportIsError() throws Exception {
        CliHarness cli = withCases("samples/auth.log");
        Path folder = Files.createDirectory(dataDir.resolve("report-folder"));

        Run r = cli.run("report", "CASE-0001", "-o", folder.toString());

        assertEquals(1, r.exitCode(), r.both());
        assertTrue(r.err().startsWith("Error: Could not write report to " + folder), r.both());
        assertEquals(1, r.err().strip().lines().count(), r.both());
    }

    @Test
    @DisplayName("summarize names the imported files when the requested one is unknown")
    void summarizeUnknownFileListsImportedFiles() {
        CliHarness cli = withCases(ALL_SAMPLES);
        assertOneLineError(cli.run("summarize", "missing.log"),
                "Error: No imported file named 'missing.log'. Imported files: alerts.json, auth.log, access.log");
    }

    // ---- --data-dir isolation and configuration --------------------------------------------

    @Test
    @DisplayName("--data-dir keeps each folder's events and cases separate, and creates the folder if needed")
    void dataDirIsolation(@TempDir Path other) {
        Path nested = other.resolve("deep/nested/data");
        CliHarness a = withCases(ALL_SAMPLES);
        CliHarness b = new CliHarness(nested);

        assertAll(
                () -> assertTrue(Files.isRegularFile(dataDir.resolve("events.jsonl")), "events saved in folder A"),
                () -> assertTrue(Files.isRegularFile(dataDir.resolve("cases/CASE-0001.json")), "cases saved in folder A"),
                () -> assertEquals("No cases yet. Import files, then run: triagedesk detect", b.run("cases").out().strip()),
                () -> assertEquals("No data. Import a file to begin.", b.run("stats").out().strip()),
                () -> assertOneLineError(b.run("show", "CASE-0001"), "Error: No case with ID CASE-0001"));

        Run imported = b.run("import", "samples/auth.log");
        assertEquals(0, imported.exitCode(), imported.both());
        assertTrue(Files.isRegularFile(nested.resolve("events.jsonl")), "missing folders are created");
        assertEquals(1, b.run("detect").out().lines().filter(l -> l.startsWith("CASE-")).count(),
                "folder B numbers its own cases");
        assertEquals(4, a.run("cases").out().lines().count(), "folder A still has its 3 cases (plus header)");
    }

    @Test
    @DisplayName("The short option -d works like --data-dir")
    void shortDataDirOption() {
        cli().run("import", "samples/auth.log");
        Run r = CliHarness.runRaw(() -> AppConfig.load(null, CliHarness.OFFLINE), "-d", dataDir.toString(), "stats");
        assertTrue(r.out().contains("Total events:   35"), r.both());
    }

    @Test
    @DisplayName("Without an AI key, AI commands fail with one Error line before any network call; others still work")
    void realProviderWithoutKeyFailsCleanly() throws Exception {
        withCases("samples/auth.log");
        CliHarness noKey = new CliHarness(dataDir, Map.of("LLM_PROVIDER", "openai"));

        Run triage = noKey.run("triage", "CASE-0001");
        assertEquals(1, triage.exitCode(), triage.both());
        assertTrue(triage.err().startsWith("Error: LLM_API_KEY is not set."), triage.both());
        assertEquals(1, triage.err().strip().lines().count());
        assertTrue(noKey.run("show", "CASE-0001").out().contains("AI verdict: not triaged yet"), "case unchanged");

        assertEquals(1, noKey.run("ask", "who?").exitCode());
        assertEquals(1, noKey.run("summarize", "auth.log").exitCode());

        Path file = dataDir.resolve("reports/no-ai.md");
        Run report = noKey.run("report", "CASE-0001", "-o", file.toString());
        assertAll(
                () -> assertEquals(0, report.exitCode(), "the report is still written: " + report.both()),
                () -> assertTrue(report.err().startsWith("Warning: AI narrative unavailable: LLM_API_KEY is not set."),
                        report.both()),
                () -> assertTrue(Files.readString(file).contains("[AI narrative unavailable]")));

        Run cases = noKey.run("cases");
        assertEquals(0, cases.exitCode());
        assertNotEquals("", cases.out());
    }
}
