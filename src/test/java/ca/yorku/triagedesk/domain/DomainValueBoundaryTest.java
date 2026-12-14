package ca.yorku.triagedesk.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** Verdict parsing, Severity ordering and weights, and DashboardStats on empty input. */
class DomainValueBoundaryTest {

    // ---- Verdict.parse ----

    @ParameterizedTest(name = "\"{0}\" -> {1}")
    @DisplayName("Verdict.parse ignores case, surrounding whitespace, and accepts spaces/hyphens and tp/fp")
    @CsvSource(delimiter = '|', value = {
            "true_positive       | TRUE_POSITIVE",
            "TRUE_POSITIVE       | TRUE_POSITIVE",
            "True Positive       | TRUE_POSITIVE",
            "'  true-positive  ' | TRUE_POSITIVE",
            "tp                  | TRUE_POSITIVE",
            "'TP\t'              | TRUE_POSITIVE",
            "false_positive      | FALSE_POSITIVE",
            "False-Positive      | FALSE_POSITIVE",
            "'\t fp \t'          | FALSE_POSITIVE",
            "benign              | BENIGN",
            "' BeNiGn '          | BENIGN",
            "needs review        | NEEDS_REVIEW",
            "NEEDS-REVIEW        | NEEDS_REVIEW",
    })
    void verdictParseKnownSpellings(String text, Verdict expected) {
        assertEquals(expected, Verdict.parse(text));
    }

    @ParameterizedTest(name = "\"{0}\" -> NEEDS_REVIEW")
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "maybe", "positive", "true", "truepositive", "t p", "tpx", "malicious",
            "TRUE_POSITIVE.", "\"benign\"", "benign because the IP is internal"})
    @DisplayName("Verdict.parse falls back to NEEDS_REVIEW for anything it cannot recognise")
    void verdictParseUnknownGivesNeedsReview(String text) {
        assertEquals(Verdict.NEEDS_REVIEW, Verdict.parse(text));
    }

    @ParameterizedTest
    @EnumSource(Verdict.class)
    @DisplayName("Verdict.parse(name()) and parse(lower-case name) round-trip every verdict")
    void verdictParseRoundTrip(Verdict v) {
        assertEquals(v, Verdict.parse(v.name()));
        assertEquals(v, Verdict.parse(v.name().toLowerCase()));
    }

    // ---- Severity ----

    @Test
    @DisplayName("Severities are ordered LOW < MEDIUM < HIGH < CRITICAL with weights 1..4")
    void severityOrderAndWeights() {
        assertEquals(List.of(Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL),
                Arrays.stream(Severity.values()).sorted().toList());
        for (Severity s : Severity.values()) {
            assertEquals(s.ordinal() + 1, s.weight(), s.name());
        }
    }

    @ParameterizedTest(name = "max({0}, {1}) = {2}")
    @DisplayName("Severity.max is symmetric and returns the more severe value")
    @CsvSource({
            "LOW,      LOW,      LOW",
            "LOW,      MEDIUM,   MEDIUM",
            "HIGH,     MEDIUM,   HIGH",
            "CRITICAL, LOW,      CRITICAL",
            "HIGH,     CRITICAL, CRITICAL",
            "CRITICAL, CRITICAL, CRITICAL",
    })
    void severityMax(Severity a, Severity b, Severity expected) {
        assertEquals(expected, Severity.max(a, b));
        assertEquals(expected, Severity.max(b, a));
    }

    @ParameterizedTest(name = "level {0} -> {1}")
    @DisplayName("Wazuh levels map to severity with boundaries at 7, 10 and 12")
    @CsvSource({
            "-1, LOW", "0, LOW", "6, LOW",
            "7, MEDIUM", "9, MEDIUM",
            "10, HIGH", "11, HIGH",
            "12, CRITICAL", "15, CRITICAL", "16, CRITICAL",
    })
    void wazuhLevelBoundaries(int level, Severity expected) {
        assertEquals(expected, Severity.fromWazuhLevel(level));
    }

    // ---- DashboardStats ----

    @Test
    @DisplayName("DashboardStats with no events and null maps is empty, with empty (not null) maps")
    void dashboardStatsAllNull() {
        DashboardStats stats = new DashboardStats(0, null, null, null);

        assertTrue(stats.isEmpty());
        assertEquals(Map.of(), stats.topSourceIps());
        assertEquals(Map.of(), stats.topUsers());
        assertEquals(Map.of(), stats.casesByState());
    }

    @Test
    @DisplayName("DashboardStats is still empty when every state is listed with a zero (or null) count")
    void dashboardStatsZeroCounts() {
        Map<String, Integer> states = new LinkedHashMap<>();
        states.put("NEW", 0);
        states.put("INVESTIGATING", 0);
        states.put("ESCALATED", null);
        states.put("CLOSED", 0);

        DashboardStats stats = new DashboardStats(0, Map.of(), Map.of(), states);

        assertTrue(stats.isEmpty());
        assertEquals(List.of("NEW", "INVESTIGATING", "ESCALATED", "CLOSED"), List.copyOf(stats.casesByState().keySet()),
                "insertion order is kept");
    }

    @ParameterizedTest(name = "events={0}, closed cases={1} -> not empty")
    @DisplayName("One event or one case (in any state) makes the dashboard non-empty")
    @CsvSource({"1, 0", "0, 1", "5, 3"})
    void dashboardStatsNotEmpty(int events, int closed) {
        Map<String, Integer> states = new HashMap<>(Map.of("NEW", 0, "CLOSED", closed));

        assertFalse(new DashboardStats(events, null, null, states).isEmpty());
    }
}
