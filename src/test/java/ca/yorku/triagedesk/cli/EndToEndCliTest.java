package ca.yorku.triagedesk.cli;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.cli.CliHarness.Run;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.io.TempDir;

/**
 * The full analyst workflow on the three sample files, run through the CLI in one data
 * folder, in order. It replaces the old manual CLI demo script: import, detect, case list
 * and details, the case lifecycle (including refused transitions), notes, enrichment without
 * intel keys, ATT&CK mapping, the AI commands with the offline mock model, the response plan,
 * the report and the dashboard, and finally a "restart" that must keep everything.
 *
 * <p>Every CLI run builds a new TriageDeskCli and SocAssistant, like a new process, so each
 * step also proves that the previous steps were saved to the data folder. The steps share one
 * folder and depend on each other, so they run in the given order.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DisplayName("End-to-end CLI workflow on the sample data")
class EndToEndCliTest {

    @TempDir
    static Path dataDir;

    /** Output of `cases` just before the restart step. */
    private static String casesBeforeRestart;

    private static Run run(String... args) {
        return new CliHarness(dataDir).run(args);
    }

    private static Run ok(String... args) {
        Run r = run(args);
        assertEquals(0, r.exitCode(), String.join(" ", args) + "\n" + r.both());
        assertEquals("", r.err(), String.join(" ", args) + " writes nothing to stderr\n" + r.both());
        return r;
    }

    private static void fails(String expectedError, String... args) {
        Run r = run(args);
        assertAll(String.join(" ", args),
                () -> assertEquals(1, r.exitCode(), r.both()),
                () -> assertEquals(expectedError, r.err().strip(), r.both()));
    }

    private static String state(String caseId) {
        String first = ok("show", caseId).out().lines().findFirst().orElseThrow();
        return first.substring(first.indexOf('[') + 1, first.indexOf(']'));
    }

    private static boolean hasLine(String text, String regex) {
        return Pattern.compile(regex, Pattern.MULTILINE).matcher(text).find();
    }

    @Test
    @Order(1)
    @DisplayName("1. An empty data folder: detect needs data, stats and cases are empty")
    void emptyStart() {
        fails("Error: Import a file first", "detect");
        assertEquals("No data. Import a file to begin.", ok("stats").out().strip());
        assertEquals("No cases yet. Import files, then run: triagedesk detect", ok("cases").out().strip());
    }

    @Test
    @Order(2)
    @DisplayName("2. Import the three sample files in one command")
    void importSamples() {
        Run r = ok("import", "samples/alerts.json", "samples/auth.log", "samples/access.log");
        assertEquals(List.of(
                "Imported 12 events from alerts.json (wazuh format), skipped 0 unreadable lines",
                "Imported 35 events from auth.log (auth format), skipped 0 unreadable lines",
                "Imported 51 events from access.log (apache format), skipped 0 unreadable lines"),
                r.out().lines().toList());
    }

    @Test
    @Order(3)
    @DisplayName("3. detect finds the documented 8 findings in 3 cases; running it again adds nothing")
    void detect() {
        List<String> lines = ok("detect").out().lines().toList();
        assertAll(
                () -> assertEquals("Detectors found 8 findings.", lines.get(0)),
                () -> assertEquals("3 case(s) created or updated:", lines.get(1)),
                () -> assertEquals("ID         STATE         SEVERITY PRI FIND  TITLE", lines.get(2)),
                () -> assertTrue(lines.get(3).startsWith("CASE-0001  NEW           HIGH      80    4  Brute force from 203.0.113.7"),
                        lines.get(3)),
                () -> assertTrue(lines.get(4).startsWith("CASE-0003  NEW           CRITICAL  80    1  Wazuh rule 510"),
                        lines.get(4)),
                () -> assertTrue(lines.get(5).startsWith("CASE-0002  NEW           HIGH      75    3  Wazuh rule 31151"),
                        lines.get(5)),
                () -> assertEquals(6, lines.size(), String.join("\n", lines)),
                () -> assertTrue(lines.stream().allMatch(l -> l.length() <= 44 + 80), "titles are cut to 80 characters"),
                () -> assertTrue(lines.get(3).endsWith("..."), "a long title ends with ..."));

        Run again = ok("detect");
        assertEquals(List.of("Detectors found 8 findings.",
                "No new cases: every finding is already part of an existing case."), again.out().lines().toList());
        assertFalse(Files.exists(dataDir.resolve("cases/CASE-0004.json")), "no duplicate case saved");
    }

    @Test
    @Order(4)
    @DisplayName("4. cases lists the queue highest priority first")
    void listCases() {
        List<String> ids = ok("cases").out().lines().skip(1).map(l -> l.substring(0, 9)).toList();
        assertEquals(List.of("CASE-0001", "CASE-0003", "CASE-0002"), ids);
    }

    @Test
    @Order(5)
    @DisplayName("5. show prints the SSH case's findings and technique IDs; an unknown ID is an error")
    void showCase() {
        String out = ok("show", "CASE-0001").out();
        assertAll(
                () -> assertTrue(out.startsWith("CASE-0001  [NEW]  HIGH  priority 80"), out),
                () -> assertTrue(out.contains("Findings (4):"), out),
                () -> assertTrue(out.contains("  - [brute_force] HIGH"), out),
                () -> assertTrue(out.contains("  - [success_after_failure] HIGH"), out),
                () -> assertTrue(out.contains("Successful login as deploy from 203.0.113.7"), out),
                () -> assertTrue(out.contains("ATT&CK technique IDs from detections: T1110.001, T1110, T1078"), out),
                () -> assertTrue(out.contains("AI verdict: not triaged yet"), out),
                () -> assertTrue(out.contains("Allowed actions: start, close"), out),
                () -> assertTrue(out.contains("Notes (0):"), out),
                () -> assertTrue(hasLine(out, "^  \\[\\S+\\] Case created from 4 finding\\(s\\)$"), out),
                () -> assertFalse(out.contains("Indicators:"), "not enriched yet"));

        fails("Error: No case with ID CASE-9999", "show", "CASE-9999");
    }

    @Test
    @Order(6)
    @DisplayName("6. A transition the state does not allow is refused and the case stays NEW")
    void refusedTransition() {
        fails("Error: Cannot escalate a case that is NEW. Allowed: start, close",
                "status", "CASE-0001", "escalate", "-m", "too early");
        fails("Error: Cannot reopen a case that is NEW. Allowed: start, close", "status", "CASE-0001", "reopen");
        assertEquals("NEW", state("CASE-0001"));
    }

    @Test
    @Order(7)
    @DisplayName("7. start moves the case to INVESTIGATING")
    void startInvestigation() {
        assertEquals("CASE-0001 is now INVESTIGATING.", ok("status", "CASE-0001", "start").out().strip());
        assertTrue(ok("show", "CASE-0001").out().contains("Allowed actions: escalate, close"));
    }

    @Test
    @Order(8)
    @DisplayName("8. note adds a timestamped note")
    void addNote() {
        assertEquals("Note added to CASE-0001 (1 notes).",
                ok("note", "CASE-0001", "Disabled", "the", "deploy", "account").out().strip());
        String out = ok("show", "CASE-0001").out();
        assertTrue(out.contains("Notes (1):"), out);
        assertTrue(hasLine(out, "^  \\[\\S+\\] Disabled the deploy account$"), out);
    }

    @Test
    @Order(9)
    @DisplayName("9. enrich without intel API keys lists the indicators with score n/a instead of failing")
    void enrichWithoutKeys() {
        String ssh = ok("enrich", "CASE-0001").out();
        assertAll(
                () -> assertTrue(ssh.startsWith("No threat-intel provider configured"), ssh),
                () -> assertTrue(ssh.contains("ip       n/a  203.0.113.7"), ssh),
                () -> assertFalse(ssh.matches("(?s).*\\b\\d{1,3}\\s{2}203\\.0\\.113\\.7.*"), "no score without a provider"));

        String web = ok("enrich", "CASE-0002").out();
        assertTrue(web.contains("ip       n/a  198.51.100.23"), web);
        assertTrue(web.contains("domain   n/a  sqlmap.org"), web);

        assertTrue(ok("show", "CASE-0001").out().contains("Indicators:"), "indicators are saved on the case");
    }

    @Test
    @Order(10)
    @DisplayName("10. map resolves the detections' techniques; --ai with the mock model adds none")
    void mapAttack() {
        String ssh = ok("map", "CASE-0001").out();
        assertAll(
                () -> assertTrue(hasLine(ssh, "^  T1110\\.001 +detection +Password Guessing"), ssh),
                () -> assertTrue(hasLine(ssh, "^  T1110 +detection +Brute Force"), ssh),
                () -> assertTrue(hasLine(ssh, "^  T1078 +detection +Valid Accounts"), ssh),
                () -> assertFalse(hasLine(ssh, "^  T\\S+ +AI "), "no AI-sourced technique without --ai"));

        Run withAi = ok("map", "CASE-0001", "--ai");
        assertTrue(hasLine(withAi.out(), "^  T1110\\.001 +detection "), withAi.out());
        assertFalse(hasLine(withAi.out(), "^  T\\S+ +AI "), "the offline model suggests nothing: " + withAi.out());

        String web = ok("map", "CASE-0002").out();
        assertTrue(hasLine(web, "^  T1190 +detection +Exploit Public-Facing Application"), web);
        assertTrue(ok("show", "CASE-0001").out().contains("ATT&CK techniques:"), "techniques are saved");
    }

    @Test
    @Order(11)
    @DisplayName("11. triage with the mock model stores NEEDS_REVIEW; it moves a NEW case to INVESTIGATING")
    void triage() {
        String out = ok("triage", "CASE-0001").out();
        assertAll(
                () -> assertTrue(out.startsWith("Investigating CASE-0001 with mock"), out),
                () -> assertTrue(out.contains("Verdict:    NEEDS_REVIEW (confidence 0.00)"), out),
                () -> assertTrue(out.contains("Tool calls (1):"), out),
                () -> assertTrue(out.contains("Case CASE-0001 is now INVESTIGATING."), out),
                () -> assertTrue(out.contains("Model calls: 2"), out));

        assertEquals("NEW", state("CASE-0003"));
        assertTrue(ok("triage", "CASE-0003").out().contains("Case CASE-0003 is now INVESTIGATING."));
        assertTrue(ok("show", "CASE-0003").out().contains("AI verdict: NEEDS_REVIEW (confidence 0.00)"));
    }

    @Test
    @Order(12)
    @DisplayName("12. summarize one imported file offline; an unknown file name lists the imported ones")
    void summarize() {
        String out = ok("summarize", "auth.log").out();
        assertAll(
                () -> assertTrue(out.startsWith("Summarising auth.log with mock"), out),
                () -> assertTrue(out.contains("Offline mode: no AI model is configured"), out),
                () -> assertTrue(out.contains("203.0.113.7"), "the tool ran on the real data: " + out),
                () -> assertTrue(out.contains("Tool calls (1):"), out));
        fails("Error: No imported file named 'missing.log'. Imported files: alerts.json, auth.log, access.log",
                "summarize", "missing.log");
    }

    @Test
    @Order(13)
    @DisplayName("13. ask answers from the imported data with its tool trace")
    void ask() {
        String out = ok("ask", "Which", "IPs", "failed", "SSH", "login", "more", "than", "10", "times?").out();
        assertTrue(out.contains("203.0.113.7"), out);
        assertTrue(out.contains("1. count_by"), out);
    }

    @Test
    @Order(14)
    @DisplayName("14. respond needs a verdict; with one it saves a plan whose steps can be ticked off")
    void respondAndDone() {
        fails("Error: Run AI Triage first: CASE-0002 has no verdict yet", "respond", "CASE-0002");

        String plan = ok("respond", "CASE-0001").out();
        assertTrue(plan.startsWith("Response plan for CASE-0001:"), plan);
        assertTrue(plan.contains("  1. [ ] Offline mode"), plan);
        assertTrue(plan.contains("Tick off a step with: triagedesk done CASE-0001 STEP_NUMBER"), plan);

        assertTrue(ok("done", "CASE-0001", "1").out().contains("  1. [x] Offline mode"));
        assertEquals(1, run("done", "CASE-0001", "2").exitCode(), "only one step exists");
        assertTrue(ok("show", "CASE-0001").out().contains("Response step 1 done"));
    }

    @Test
    @Order(15)
    @DisplayName("15. escalate with a reason moves the case to ESCALATED")
    void escalate() {
        fails("Error: A reason is required to escalate a case", "status", "CASE-0001", "escalate");
        assertEquals("CASE-0001 is now ESCALATED.",
                ok("status", "CASE-0001", "escalate", "-m", "deploy account compromised").out().strip());
        assertTrue(ok("show", "CASE-0001").out().contains("Escalated: deploy account compromised"));
    }

    @Test
    @Order(16)
    @DisplayName("16. report writes a Markdown file with every section, filled from the case data")
    void report() throws Exception {
        Path file = dataDir.resolve("reports/CASE-0001.md");
        Run r = ok("report", "CASE-0001", "-o", file.toString());
        assertTrue(r.out().contains("Report written to " + file.toAbsolutePath().normalize()), r.out());

        String md = Files.readString(file);
        assertAll(
                () -> assertTrue(md.startsWith("# Incident report: CASE-0001"), md),
                () -> assertTrue(md.contains("## Case details")),
                () -> assertTrue(md.contains("## Summary and analysis (AI-generated)")),
                () -> assertTrue(md.contains("## Findings")),
                () -> assertTrue(md.contains("## Timeline")),
                () -> assertTrue(md.contains("## Indicators of compromise")),
                () -> assertTrue(md.contains("## MITRE ATT&CK techniques")),
                () -> assertTrue(md.contains("## Triage verdict (AI-generated)")),
                () -> assertTrue(md.contains("## Response plan (AI-recommended)")),
                () -> assertTrue(md.contains("## Analyst notes")),
                () -> assertTrue(md.contains("## Case history")),
                () -> assertTrue(md.contains("203.0.113.7"), "IOC from the case"),
                () -> assertTrue(md.contains("T1110.001"), "technique from the case"),
                () -> assertTrue(md.contains("NEEDS_REVIEW"), "verdict from the case"),
                () -> assertTrue(md.contains("Disabled the deploy account"), "note from the case"),
                () -> assertTrue(md.contains("Escalated: deploy account compromised"), "history from the case"),
                () -> assertTrue(md.contains("Offline mode"), "the mock narrative is used and labelled"),
                () -> assertFalse(md.contains("[AI narrative unavailable]"), "the mock model did answer"));
    }

    @Test
    @Order(17)
    @DisplayName("17. Closing needs a resolution and a comment; a closed case refuses triage")
    void closeCases() {
        fails("Error: Close the case as true_positive, false_positive or benign",
                "status", "CASE-0003", "close", "-m", "no resolution given");
        fails("Error: A comment is required to close a case", "status", "CASE-0002", "close", "--as", "fp");
        assertEquals("NEW", state("CASE-0002"));

        assertEquals("CASE-0001 is now CLOSED.",
                ok("status", "CASE-0001", "close", "--as", "true_positive", "-m", "Contained; keys rotated").out().strip());
        assertEquals("CASE-0002 is now CLOSED.",
                ok("status", "CASE-0002", "close", "--as", "tp", "-m", "Scanner blocked at the WAF").out().strip());
        fails("Error: CASE-0001 is closed; reopen it before running AI triage", "triage", "CASE-0001");

        String out = ok("show", "CASE-0001").out();
        assertTrue(out.contains("Closed as: TRUE_POSITIVE"), out);
        assertTrue(out.contains("Allowed actions: reopen"), out);
    }

    @Test
    @Order(18)
    @DisplayName("18. reopen moves a closed case back to INVESTIGATING; the history lists every step in order")
    void reopen() {
        fails("Error: Cannot close a case that is CLOSED. Allowed: reopen",
                "status", "CASE-0001", "close", "--as", "tp", "-m", "twice");
        assertEquals("CASE-0001 is now INVESTIGATING.", ok("status", "CASE-0001", "reopen").out().strip());

        String out = ok("show", "CASE-0001").out();
        List<String> expectedOrder = List.of("Case created from 4 finding(s)", "Investigation started", "Note added",
                "IOCs updated", "ATT&CK techniques updated", "AI verdict: NEEDS_REVIEW", "Response plan set (1 steps)",
                "Response step 1 done", "Escalated: deploy account compromised",
                "Closed as TRUE_POSITIVE: Contained; keys rotated", "Reopened");
        int from = out.indexOf("History (");
        assertTrue(from >= 0, out);
        int last = from;
        for (String entry : expectedOrder) {
            int at = out.indexOf(entry, last);
            assertTrue(at > last, "history entry '" + entry + "' in order:\n" + out.substring(from));
            last = at;
        }
        assertFalse(out.contains("Closed as: "), "reopening clears the resolution: " + out);
        assertTrue(out.contains("Allowed actions: escalate, close"), out);
    }

    @Test
    @Order(19)
    @DisplayName("19. stats shows the totals and the cases by state")
    void stats() {
        String out = ok("stats").out();
        assertAll(
                () -> assertTrue(out.contains("Total events:   98"), out),
                () -> assertTrue(out.contains("Imported files: alerts.json, auth.log, access.log"), out),
                () -> assertTrue(hasLine(out, "^  203\\.0\\.113\\.7 +\\d+$"), out),
                () -> assertTrue(hasLine(out, "^  deploy +\\d+$"), out),
                () -> assertTrue(hasLine(out, "^  NEW +0$"), out),
                () -> assertTrue(hasLine(out, "^  INVESTIGATING +2$"), out),
                () -> assertTrue(hasLine(out, "^  ESCALATED +0$"), out),
                () -> assertTrue(hasLine(out, "^  CLOSED +1$"), out));
        casesBeforeRestart = ok("cases").out();
    }

    @Test
    @Order(20)
    @DisplayName("20. After a restart on the same data folder, the cases and events are all still there")
    void restartKeepsEverything() {
        assertTrue(casesBeforeRestart != null, "step 19 ran");
        CliHarness restarted = new CliHarness(dataDir);

        Run cases = restarted.run("cases");
        assertEquals(casesBeforeRestart, cases.out(), "same queue after restart");

        Run detect = restarted.run("detect");
        assertTrue(detect.out().contains("No new cases"), "no duplicates after restart: " + detect.out());

        String ssh = restarted.run("show", "CASE-0001").out();
        assertAll(
                () -> assertTrue(ssh.startsWith("CASE-0001  [INVESTIGATING]"), ssh),
                () -> assertTrue(ssh.contains("Notes (1):"), ssh),
                () -> assertTrue(ssh.contains("AI verdict: NEEDS_REVIEW"), ssh),
                () -> assertTrue(ssh.contains("1. [x] Offline mode"), ssh),
                () -> assertTrue(ssh.contains("Indicators:"), ssh),
                () -> assertTrue(ssh.contains("ATT&CK techniques:"), ssh),
                () -> assertTrue(ssh.contains("Reopened"), ssh));
        assertTrue(restarted.run("stats").out().contains("Total events:   98"));
        assertTrue(restarted.run("show", "CASE-0002").out().startsWith("CASE-0002  [CLOSED]"));
    }
}
