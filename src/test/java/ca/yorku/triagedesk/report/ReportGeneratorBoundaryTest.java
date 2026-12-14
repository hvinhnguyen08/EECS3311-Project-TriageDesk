package ca.yorku.triagedesk.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.AttackTechnique;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.Ioc;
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
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Section order, the timeline cap, Markdown table safety of log text and the missing-narrative path. */
class ReportGeneratorBoundaryTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-03T12:00:00Z"), ZoneOffset.UTC);
    private static final Instant T = Instant.parse("2026-10-28T09:00:00Z");

    @TempDir
    Path dir;

    private static SecurityEvent event(int i, String message) {
        return SecurityEvent.builder("e" + i, "b", T.plusSeconds(i)).source("apache").host("web01")
                .srcIp("203.0.113.7").message(message).build();
    }

    private static Case caseOf(List<SecurityEvent> events) {
        return new Case("CASE-0007", "Scan from 203.0.113.7",
                List.of(new Finding("WebScanDetector", "Web scan", Severity.MEDIUM, "203.0.113.7", "web01", null, null,
                        null, null, events)), CLOCK);
    }

    private static Case caseWithEvents(int count) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            events.add(event(i, "GET /p" + i));
        }
        return caseOf(events);
    }

    /** Number of cells in a Markdown table row: the unescaped pipes minus one. */
    private static int cells(String row) {
        int pipes = 0;
        for (int i = 0; i < row.length(); i++) {
            if (row.charAt(i) == '\\') {
                i++;
            } else if (row.charAt(i) == '|') {
                pipes++;
            }
        }
        return pipes - 1;
    }

    private static List<String> timelineRows(String md) {
        return md.lines().filter(l -> l.startsWith("| 2026-")).toList();
    }

    @Test
    @DisplayName("All ten sections are present exactly once, in the documented order, and the footer ends the report")
    void sectionsInOrder() {
        String md = new ReportGenerator(CLOCK).render(caseWithEvents(3), "Narrative.");

        List<String> sections = List.of("# Incident report: CASE-0007", "## Case details",
                "## Summary and analysis (AI-generated)", "## Findings", "## Timeline", "## Indicators of compromise",
                "## MITRE ATT&CK techniques", "## Triage verdict (AI-generated)", "## Response plan (AI-recommended)",
                "## Analyst notes", "## Case history");
        int last = -1;
        for (String s : sections) {
            int at = md.indexOf("\n" + s + "\n") + 1;
            if (s.startsWith("# ")) {
                at = md.startsWith(s + "\n") ? 0 : -1;
            }
            assertTrue(at > last, s + " missing or out of order");
            assertEquals(at, md.lastIndexOf(s), s + " appears twice");
            last = at;
        }
        assertTrue(md.endsWith("verify it against the evidence above.*\n"));
    }

    @ParameterizedTest(name = "{0} events -> {1} rows, {2}")
    @CsvSource({
        "1, 1, ''",
        "49, 49, ''",
        "50, 50, ''",
        "51, 50, 1 more events up to 2026-10-28T09:00:50Z are not listed.",
        "120, 50, 70 more events up to 2026-10-28T09:01:59Z are not listed."
    })
    @DisplayName("The timeline lists at most 50 events and summarises the rest in one line")
    void timelineCap(int events, int rows, String overflowLine) {
        assertEquals(50, ReportGenerator.TIMELINE_LIMIT);

        String timeline = new ReportGenerator(CLOCK).buildTimeline(caseWithEvents(events));

        assertEquals(rows, timelineRows(timeline).size());
        assertTrue(timelineRows(timeline).get(rows - 1).contains("GET /p" + (rows - 1) + " |"), "the earliest events are kept");
        if (overflowLine.isEmpty()) {
            assertFalse(timeline.contains("more events"));
        } else {
            assertTrue(timeline.contains("\n" + overflowLine + "\n"), timeline);
        }
    }

    @ParameterizedTest(name = "log text: {0}")
    @ValueSource(strings = {
        "GET /a|b HTTP/1.1",
        "cmd=ls | grep root",
        "a || b",
        "path C:\\temp\\|x",
        "trailing backslash \\",
        "line one\nline two | three",
        "carriage\r\nreturn",
        "| leading pipe"
    })
    @DisplayName("Pipes, backslashes and line breaks in log text never break the timeline table: every row keeps 6 cells")
    void logTextKeepsTheTableIntact(String message) {
        String timeline = new ReportGenerator(CLOCK).buildTimeline(caseOf(List.of(event(0, message))));

        List<String> rows = timelineRows(timeline);
        assertEquals(1, rows.size(), "a line break in the message must not start a new row:\n" + timeline);
        assertEquals(6, cells(rows.get(0)), rows.get(0));
        assertEquals(6, cells(timeline.lines().toList().get(0)), "header");
    }

    @ParameterizedTest(name = "\"{0}\" -> \"{1}\"")
    @CsvSource(delimiter = ';', quoteCharacter = '"', value = {
        "a|b; a\\|b",
        "GET /*.php; GET /\\*.php",
        "*bold* and **strong**; \\*bold\\* and \\*\\*strong\\*\\*",
        "C:\\temp\\|x; C:\\\\temp\\\\\\|x",
        "\"  padded  \"; padded",
        "\"\"; -"
    })
    @DisplayName("Table cells escape Markdown pipes, asterisks and backslashes so log text is shown literally")
    void cellEscaping(String raw, String expected) {
        assertEquals(expected, ReportGenerator.cell(raw));
    }

    @Test
    @DisplayName("Asterisks in log text are escaped in the rendered timeline, so 'GET /*.php?x=*' is not turned into italics")
    void asterisksInTimeline() {
        String md = new ReportGenerator(CLOCK).render(caseOf(List.of(event(0, "GET /*.php?x=* HTTP/1.1"))), null);

        assertTrue(md.contains("| GET /\\*.php?x=\\* HTTP/1.1 |"), md);
    }

    @Test
    @DisplayName("Pipes and asterisks in IOC sources and technique names are escaped too")
    void otherTablesAreEscaped() {
        Case c = caseWithEvents(1);
        c.setIocs(List.of(Ioc.unscored(Ioc.URL, "http://x.example.com/a|b"),
                Ioc.unscored(Ioc.IP, "203.0.113.7").withScore(87, "AbuseIPDB: 87% | *many* reports")));
        c.setTechniques(List.of(new AttackTechnique("T1110", "Brute | Force", "Credential Access")));

        String md = new ReportGenerator(CLOCK).render(c, null);

        assertTrue(md.contains("| url | http://x.example.com/a\\|b | n/a | - |"), md);
        assertTrue(md.contains("| ip | 203.0.113.7 | 87 | AbuseIPDB: 87% \\| \\*many\\* reports |"), md);
        assertTrue(md.contains("| T1110 | Brute \\| Force | Credential Access |"), md);
    }

    @ParameterizedTest(name = "narrative = \"{0}\"")
    @NullSource
    @ValueSource(strings = {"", "   ", "\n\t\n"})
    @DisplayName("A missing or blank narrative is replaced by the [AI narrative unavailable] marker")
    void narrativeUnavailable(String narrative) {
        String md = new ReportGenerator(CLOCK).render(caseWithEvents(2), narrative);

        assertTrue(md.contains("## Summary and analysis (AI-generated)\n\n[AI narrative unavailable]\n\n## Findings"), md);
    }

    @Test
    @DisplayName("A narrative is stripped of surrounding blank lines and kept otherwise unchanged (Markdown allowed)")
    void narrativeIsStripped() {
        String md = new ReportGenerator(CLOCK).render(caseWithEvents(2), "\n\n  **Attack** succeeded | see below\n\n");

        assertTrue(md.contains("(AI-generated)\n\n**Attack** succeeded | see below\n\n## Findings"));
        assertFalse(md.contains(ReportGenerator.NARRATIVE_UNAVAILABLE));
    }

    @Test
    @DisplayName("Backticks in the agent's tool trace cannot close the code span early")
    void toolTraceBackticks() {
        Case c = caseWithEvents(1);
        c.setVerdict(new TriageVerdict(Verdict.NEEDS_REVIEW, 0.5, "unclear", List.of("search_events {\"text\":\"`id`\"} -> 0")));

        String md = new ReportGenerator(CLOCK).render(c, null);

        assertTrue(md.contains("- `search_events {\"text\":\"'id'\"} -> 0`\n"), md);
    }

    @Test
    @DisplayName("A report written to a new nested directory creates it and holds exactly the rendered text")
    void generateCreatesDirectories() throws IOException {
        Case c = caseWithEvents(2);
        ReportGenerator g = new ReportGenerator(CLOCK);

        Path out = g.generate(c, "n", dir.resolve("reports/2026/CASE-0007.md"));

        assertEquals(g.render(c, "n"), Files.readString(out));
    }
}
