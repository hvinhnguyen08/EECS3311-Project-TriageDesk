package ca.yorku.triagedesk.casemgmt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.detect.DetectionEngine;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import ca.yorku.triagedesk.testutil.SampleData;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Grouping of findings into cases (C12), the 60-minute window, closed cases, idempotence and priority. */
class CaseManagerGroupingBoundaryTest {

    private static final Instant T0 = Instant.parse("2026-10-28T09:00:00Z");
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-10-30T12:00:00Z"), ZoneOffset.UTC);
    private static final String IP_A = "203.0.113.7";
    private static final String IP_B = "198.51.100.23";

    @TempDir
    Path dataDir;

    private CaseManager manager;
    private int nextEvent;

    @BeforeEach
    void setUp() {
        manager = new CaseManager(dataDir, CLOCK);
    }

    /** A one-event finding {@code seconds} after T0. */
    private Finding finding(String detector, Severity severity, String ip, String host, long seconds) {
        SecurityEvent e = SecurityEvent.builder("g" + (++nextEvent), "t", T0.plusSeconds(seconds))
                .srcIp(ip).host(host).build();
        return new Finding(detector, detector + " @" + seconds, severity, ip, host, null,
                List.of(), null, null, List.of(e));
    }

    private static List<Finding> sampleFindings() {
        return DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of())).runAll(SampleData.all());
    }

    // ---- grouping keys (C12) ----

    @ParameterizedTest(name = "[{index}] ({0},{1}) then ({2},{3}) -> {4} case(s)")
    @DisplayName("Findings group by source IP; the host is used only for findings without an IP")
    @CsvSource({
            // ip1,        host1, ip2,           host2, cases
            "203.0.113.7,  web01, 203.0.113.7,   web01, 1",   // same IP, same host
            "203.0.113.7,  web01, 203.0.113.7,   db01,  1",   // same IP, other host: IP wins
            "203.0.113.7,  web01, 198.51.100.23, web01, 2",   // other IP, same host: separate attacks
            ",             web01, ,              web01, 1",   // host-only findings on the same host
            ",             web01, ,              db01,  2",   // host-only findings on other hosts
            "203.0.113.7,  web01, ,              web01, 1",   // host-only finding joins the IP case on its host
            ",             web01, 203.0.113.7,   web01, 2",   // an IP finding never groups by host
            ",             ,      ,              ,      2",   // nothing to group by
            "203.0.113.7,  ,      ,              ,      2",
    })
    void groupingKeys(String ip1, String host1, String ip2, String host2, int expectedCases) {
        List<Case> cases = manager.createCases(List.of(
                finding("a", Severity.LOW, ip1, host1, 0),
                finding("b", Severity.LOW, ip2, host2, 300)));

        assertEquals(expectedCases, cases.size());
        assertEquals(expectedCases, manager.listCases().size());
        assertEquals(2, manager.listCases().stream().mapToInt(c -> c.getFindings().size()).sum());
    }

    @ParameterizedTest(name = "[{index}] second finding at {0}s -> joins: {1}")
    @DisplayName("60-minute window, existing case path: exactly 60 min (either side) joins, 60 min + 1 s does not")
    @CsvSource({
            "0,      true",
            "3599,   true",
            "3600,   true",
            "3601,   false",
            "-3600,  true",
            "-3601,  false",
            "86400,  false",
    })
    void windowBoundaryAgainstAnExistingCase(long seconds, boolean joins) {
        manager.createCases(List.of(finding("a", Severity.MEDIUM, IP_A, null, 0)));

        List<Case> affected = manager.createCases(List.of(finding("b", Severity.HIGH, IP_A, null, seconds)));

        assertEquals(1, affected.size());
        assertEquals(joins ? "CASE-0001" : "CASE-0002", affected.get(0).getId());
        assertEquals(joins ? 1 : 2, manager.listCases().size());
        assertEquals(joins ? 2 : 1, manager.getCase("CASE-0001").getFindings().size());
    }

    @ParameterizedTest(name = "[{index}] second finding at {0}s -> one case: {1}")
    @DisplayName("60-minute window, same-batch path: the same boundary applies when both findings arrive together")
    @CsvSource({"3600, true", "3601, false", "-3600, true", "-3601, false"})
    void windowBoundaryWithinOneBatch(long seconds, boolean oneCase) {
        List<Case> cases = manager.createCases(List.of(
                finding("a", Severity.LOW, IP_A, null, 0),
                finding("b", Severity.LOW, IP_A, null, seconds)));

        assertEquals(oneCase ? 1 : 2, cases.size());
    }

    @Test
    @DisplayName("related() measures the window from the group's whole time span, so findings can chain")
    void windowIsMeasuredFromTheGroupSpan() {
        List<Finding> group = new ArrayList<>(List.of(finding("a", Severity.LOW, IP_A, null, 0)));
        Finding fiftyMin = finding("b", Severity.LOW, IP_A, null, 50 * 60);
        Finding late = finding("c", Severity.LOW, IP_A, null, 110 * 60);

        assertTrue(CaseManager.related(group, fiftyMin));
        assertEquals(false, CaseManager.related(group, late), "110 min after the only finding");
        group.add(fiftyMin);
        assertTrue(CaseManager.related(group, late), "60 min after the group's last finding");

        List<Case> cases = manager.createCases(List.of(
                finding("a", Severity.LOW, IP_B, null, 0),
                finding("b", Severity.LOW, IP_B, null, 50 * 60),
                finding("c", Severity.LOW, IP_B, null, 110 * 60)));
        assertEquals(1, cases.size());
        assertEquals("a @0 (+2 related)", cases.get(0).getTitle());
    }

    @Test
    @DisplayName("A grouped case takes the title of its most severe finding and the highest severity")
    void groupTitleAndSeverity() {
        List<Case> cases = manager.createCases(List.of(
                finding("low", Severity.LOW, IP_A, null, 0),
                finding("crit", Severity.CRITICAL, IP_A, null, 60),
                finding("high", Severity.HIGH, IP_A, null, 120)));

        Case c = cases.get(0);
        assertEquals("crit @60 (+2 related)", c.getTitle());
        assertEquals(Severity.CRITICAL, c.getSeverity());
    }

    // ---- closed cases ----

    @Test
    @DisplayName("A closed case never absorbs a related finding: a new case is opened and the closed one is untouched")
    void closedCaseNeverAbsorbsNewFindings() {
        manager.createCases(List.of(finding("a", Severity.LOW, IP_A, "web01", 0)));
        manager.applyAction("CASE-0001", CaseActions.CLOSE, "benign", "scanner");
        List<String> historyBefore = manager.getCase("CASE-0001").getHistory();

        List<Case> affected = manager.createCases(List.of(
                finding("b", Severity.HIGH, IP_A, "web01", 60),
                finding("c", Severity.LOW, null, "web01", 120)));

        assertEquals(List.of("CASE-0002"), affected.stream().map(Case::getId).toList());
        assertEquals(2, affected.get(0).getFindings().size(), "the two new findings group together");
        Case closed = manager.getCase("CASE-0001");
        assertTrue(closed.isClosed());
        assertEquals(1, closed.getFindings().size());
        assertEquals(historyBefore, closed.getHistory());
    }

    @Test
    @DisplayName("A reopened case absorbs related findings again")
    void reopenedCaseAbsorbsAgain() {
        manager.createCases(List.of(finding("a", Severity.LOW, IP_A, null, 0)));
        manager.applyAction("CASE-0001", CaseActions.CLOSE, "fp", "test");
        manager.applyAction("CASE-0001", CaseActions.REOPEN, null);

        List<Case> affected = manager.createCases(List.of(finding("b", Severity.HIGH, IP_A, null, 60)));

        assertEquals("CASE-0001", affected.get(0).getId());
        assertEquals(2, affected.get(0).getFindings().size());
        assertEquals(Severity.HIGH, affected.get(0).getSeverity());
    }

    // ---- idempotence ----

    @Test
    @DisplayName("Re-running detection after a restart adds nothing (evidence keys survive the JSON round trip)")
    void detectionIsIdempotentAcrossARestart() {
        manager.createCases(sampleFindings());

        CaseManager reloaded = new CaseManager(dataDir, CLOCK);
        reloaded.load();
        List<Case> again = reloaded.createCases(sampleFindings());

        assertEquals(List.of(), again);
        assertEquals(3, reloaded.listCases().size());
    }

    @Test
    @DisplayName("Re-running detection after the cases were closed does not reopen them as new cases")
    void detectionIsIdempotentForClosedCases() {
        manager.createCases(sampleFindings());
        for (Case c : manager.listCases()) {
            manager.applyAction(c.getId(), CaseActions.CLOSE, "benign", "lab exercise");
        }

        List<Case> again = manager.createCases(sampleFindings());

        assertEquals(List.of(), again);
        assertEquals(3, manager.listCases().size());
    }

    @Test
    @DisplayName("When a re-run also contains one new finding, only that finding is added")
    void rerunWithOneNewFindingAddsOnlyIt() {
        Finding a = finding("a", Severity.LOW, IP_A, null, 0);
        Finding b = finding("b", Severity.LOW, IP_B, null, 0);
        manager.createCases(List.of(a, b));
        Finding c = finding("c", Severity.MEDIUM, IP_A, null, 120);

        List<Case> affected = manager.createCases(List.of(b, c, a));

        assertEquals(1, affected.size());
        assertEquals("CASE-0001", affected.get(0).getId());
        assertEquals(2, manager.getCase("CASE-0001").getFindings().size());
        assertEquals(1, manager.getCase("CASE-0002").getFindings().size());
    }

    @Test
    @DisplayName("The same detector on different evidence is a new finding, another detector on the same evidence too")
    void evidenceKeyIsDetectorPlusEventIds() {
        SecurityEvent e = SecurityEvent.builder("shared", "t", T0).srcIp(IP_A).build();
        Finding first = new Finding("brute_force", "x", Severity.LOW, IP_A, null, null, null, null, null, List.of(e));
        Finding sameAgain = new Finding("brute_force", "renamed", Severity.HIGH, IP_A, null, null, null, null, null, List.of(e));
        Finding otherDetector = new Finding("wazuh", "x", Severity.LOW, IP_A, null, null, null, null, null, List.of(e));
        manager.createCases(List.of(first));

        assertEquals(List.of(), manager.createCases(List.of(sameAgain)));
        assertEquals(1, manager.createCases(List.of(otherDetector)).size());
        assertEquals(2, manager.getCase("CASE-0001").getFindings().size());
    }

    // ---- priority ----

    @ParameterizedTest(name = "{0}, {1} finding(s), {2} detector(s) -> {3}")
    @DisplayName("Priority = 20 x severity weight + 5 per extra finding (max 15) + 5 when detectors agree")
    @CsvSource({
            "LOW,       1,  1, 20",
            "MEDIUM,    1,  1, 40",
            "HIGH,      1,  1, 60",
            "CRITICAL,  1,  1, 80",
            "HIGH,      2,  1, 65",
            "HIGH,      2,  2, 70",
            "HIGH,      3,  1, 70",
            "HIGH,      4,  1, 75",
            "HIGH,      5,  1, 75",    // extra-finding bonus capped at 15
            "HIGH,      20, 1, 75",
            "HIGH,      20, 5, 80",    // agreement bonus is 5, however many detectors
            "LOW,       4,  2, 40",
            "CRITICAL,  4,  2, 100",   // the maximum: 80 + 15 + 5
            "CRITICAL,  50, 9, 100",
    })
    void priorityTable(Severity severity, int findingCount, int detectorCount, int expected) {
        List<Finding> findings = new ArrayList<>();
        findings.add(finding("d0", severity, IP_A, null, 0));
        for (int i = 1; i < findingCount; i++) {
            findings.add(finding("d" + (i % detectorCount), Severity.LOW, IP_A, null, i));
        }
        Case c = new Case("CASE-9999", "t", findings, CLOCK);

        assertEquals(expected, CaseManager.computePriority(c));
    }

    @Test
    @DisplayName("Priority is recomputed and saved when a finding joins a case, and the queue is re-sorted")
    void priorityIsRecomputedWhenAFindingJoins() {
        manager.createCases(List.of(
                finding("a", Severity.MEDIUM, IP_A, null, 0),
                finding("b", Severity.MEDIUM, IP_B, null, 0)));
        assertEquals(List.of("CASE-0001", "CASE-0002"), manager.listCases().stream().map(Case::getId).toList());

        manager.createCases(List.of(finding("c", Severity.HIGH, IP_B, null, 60)));

        Case grown = manager.getCase("CASE-0002");
        assertEquals(60 + 5 + 5, grown.getPriority());
        assertEquals(List.of("CASE-0002", "CASE-0001"), manager.listCases().stream().map(Case::getId).toList());
        CaseManager reloaded = new CaseManager(dataDir, CLOCK);
        reloaded.load();
        assertEquals(70, reloaded.getCase("CASE-0002").getPriority());
    }
}
