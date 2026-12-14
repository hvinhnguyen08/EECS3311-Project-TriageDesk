package ca.yorku.triagedesk.detect;

import static ca.yorku.triagedesk.detect.TestEvents.alert;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Rule-level boundary, the level-to-severity table and the merging of repeated alerts. */
class WazuhAlertDetectorBoundaryTest {

    private static final String IP = "203.0.113.7";

    @ParameterizedTest(name = "min level {0}, alert level {1} -> {2} finding(s)")
    @CsvSource({
            "7,  6,  0",   // one below the default
            "7,  7,  1",   // exactly at the default
            "7,  15, 1",
            "7,  0,  0",
            "10, 9,  0",
            "10, 10, 1",
            "1,  0,  0",
            "1,  1,  1",
    })
    void ruleLevelBoundaryIsInclusive(int minLevel, int level, int expected) {
        List<Finding> findings = new WazuhAlertDetector(minLevel).detect(List.of(alert("5763", level, IP, "web01", 0)));

        assertEquals(expected, findings.size());
    }

    @ParameterizedTest(name = "level {0} -> {1}")
    @CsvSource({
            "0,  LOW",
            "6,  LOW",
            "7,  MEDIUM",
            "9,  MEDIUM",
            "10, HIGH",
            "11, HIGH",
            "12, CRITICAL",
            "15, CRITICAL",
    })
    @DisplayName("Severity.fromWazuhLevel table, and the detector uses it for the finding")
    void wazuhLevelMapsToSeverity(int level, Severity expected) {
        assertEquals(expected, Severity.fromWazuhLevel(level));

        Finding f = new WazuhAlertDetector(0).detect(List.of(alert("100", level, IP, "web01", 0))).get(0);
        assertEquals(expected, f.severity());
        assertTrue(f.title().startsWith("Wazuh rule 100 (level " + level + "): rule 100"), f.title());
    }

    @ParameterizedTest(name = "[{index}] {0}/{1}/{2} and {3}/{4}/{5} -> {6} finding(s)")
    @CsvSource(value = {
            // rule1, ip1,          host1, rule2, ip2,             host2, findings
            "5763,   203.0.113.7,   web01, 5763,  203.0.113.7,    web01, 1",   // same rule, same IP
            "5763,   203.0.113.7,   web01, 5763,  203.0.113.7,    web02, 1",   // same IP on two hosts: still one attacker
            "5763,   203.0.113.7,   web01, 5763,  198.51.100.44,  web01, 2",   // different IP
            "5763,   203.0.113.7,   web01, 5710,  203.0.113.7,    web01, 2",   // different rule
            "510,    NULL,          db01,  510,   NULL,           db01,  1",   // no IP: grouped by host
            "510,    NULL,          db01,  510,   NULL,           db02,  2",
            "510,    NULL,          db01,  510,   203.0.113.7,    db01,  2",   // IP vs host subject
            "510,    NULL,          NULL,  510,   NULL,           NULL,  1",
    }, nullValues = "NULL")
    @DisplayName("Alerts are merged by rule and source IP (or host when there is no IP)")
    void mergeKeyIsRuleAndSubject(String rule1, String ip1, String host1, String rule2, String ip2, String host2,
                                  int expected) {
        List<Finding> findings = new WazuhAlertDetector(7).detect(List.of(
                alert(rule1, 10, ip1, host1, 0), alert(rule2, 10, ip2, host2, 60)));

        assertEquals(expected, findings.size());
        if (expected == 1) {
            Finding f = findings.get(0);
            assertEquals(2, f.events().size());
            assertTrue(f.title().endsWith("[2 alerts]"), f.title());
            assertEquals(host1 != null && host1.equals(host2) ? host1 : null, f.host(),
                    "host is kept only when both alerts agree");
        } else {
            assertTrue(findings.stream().noneMatch(f -> f.title().contains("alerts]")));
        }
    }

    @Test
    @DisplayName("Repeated alerts out of time order become one finding spanning all of them")
    void repeatedAlertsMergeIntoOneFindingWithTheHighestLevel() {
        List<SecurityEvent> events = new ArrayList<>();
        int[] levels = {7, 10, 12, 10, 7};
        for (int i = 0; i < levels.length; i++) {
            events.add(alert("5763", levels[i], IP, "web01", i * 60));
        }
        Collections.reverse(events);

        List<Finding> findings = new WazuhAlertDetector(7).detect(events);

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals(5, f.events().size());
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.title().startsWith("Wazuh rule 5763 (level 12)"), f.title());
        assertTrue(f.title().endsWith("[5 alerts]"), f.title());
        assertEquals(TestEvents.T0, f.firstSeen());
        assertEquals(TestEvents.T0.plusSeconds(240), f.lastSeen());
    }

    @Test
    void alertsBelowTheLevelAreNotMergedIntoAGroup() {
        List<Finding> findings = new WazuhAlertDetector(7).detect(List.of(
                alert("5763", 6, IP, "web01", 0),
                alert("5763", 8, IP, "web01", 10),
                alert("5763", 3, IP, "web01", 20)));

        assertEquals(1, findings.size());
        assertEquals(1, findings.get(0).events().size());
        assertFalse(findings.get(0).title().contains("alerts]"), findings.get(0).title());
        assertEquals(Severity.MEDIUM, findings.get(0).severity());
    }

    @Test
    void nonWazuhEventsAreIgnoredWhateverTheirLevel() {
        SecurityEvent auth = SecurityEvent.builder("x", "auth.log", TestEvents.T0)
                .source("auth").srcIp(IP).ruleId("5763").ruleLevel(15).category(SecurityEvent.ALERT).build();

        assertEquals(List.of(), new WazuhAlertDetector(0).detect(List.of(auth)));
        assertEquals(List.of(), new WazuhAlertDetector(7).detect(List.of()));
    }

    @Test
    void mergedAlertsDropFieldsThatDiffer() {
        SecurityEvent a = SecurityEvent.builder("a", "alerts.json", TestEvents.T0).source("wazuh").srcIp(IP)
                .host("web01").user("root").ruleId("5763").ruleLevel(10).message("m").build();
        SecurityEvent b = SecurityEvent.builder("b", "alerts.json", TestEvents.T0.plusSeconds(5)).source("wazuh").srcIp(IP)
                .host("web01").user("admin").ruleId("5763").ruleLevel(10).message("m").build();

        Finding f = new WazuhAlertDetector(7).detect(List.of(a, b)).get(0);

        assertEquals(IP, f.srcIp());
        assertEquals("web01", f.host());
        assertNull(f.user(), "two different accounts");
    }
}
