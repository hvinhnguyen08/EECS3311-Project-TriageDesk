package ca.yorku.triagedesk.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** {@link Case#snapshot()} / {@link Case#fromSnapshot} as the persistence boundary of a case. */
class CaseSnapshotTest {

    private static final Clock CREATED = Clock.fixed(Instant.parse("2026-10-30T12:00:00.987Z"), ZoneOffset.UTC);
    private static final Clock LATER = Clock.fixed(Instant.parse("2026-11-02T08:00:00Z"), ZoneOffset.UTC);
    private static final ObjectMapper JSON = Json.mapper();

    private static Finding finding() {
        SecurityEvent e = SecurityEvent.builder("auth:1", "batch-1", Instant.parse("2026-10-28T09:00:00Z"))
                .source("auth").host("web01").user("root").srcIp("203.0.113.7")
                .category(SecurityEvent.AUTH_FAILURE).mitreIds(List.of("T1110")).attribute("port", "22").build();
        return new Finding("brute_force", "Brute force", Severity.HIGH, "203.0.113.7", "web01", "root",
                List.of("T1110.001"), null, null, List.of(e));
    }

    /** A case with every optional part filled in. */
    private static Case fullCase() {
        Case c = new Case("CASE-0007", "Brute force", List.of(finding()), CREATED);
        c.setPriority(65);
        c.setIocs(List.of(new Ioc(Ioc.IP, "203.0.113.7", 90, "AbuseIPDB"), Ioc.unscored(Ioc.DOMAIN, "evil.example")));
        c.setTechniques(List.of(new AttackTechnique("T1110.001", "Password Guessing", "Credential Access")));
        c.setVerdict(new TriageVerdict(Verdict.TRUE_POSITIVE, 0.75, "reason", List.of("search_events", "count_by")));
        c.setResponsePlan(new ResponsePlan(List.of("Block", "Reset", "Review")));
        c.getResponsePlan().markDone(0);
        c.getResponsePlan().markDone(2);
        c.addNote("checked");
        c.startInvestigation();
        c.escalate("L2");
        return c;
    }

    @Test
    @DisplayName("snapshot -> fromSnapshot -> snapshot is the identity, and restoring adds no history")
    void directRoundTrip() {
        Case original = fullCase();
        Case.Snapshot s = original.snapshot();

        Case restored = Case.fromSnapshot(s, LATER);

        assertEquals(s, restored.snapshot());
        assertEquals(original.getHistory(), restored.getHistory());
        assertEquals(Instant.parse("2026-10-30T12:00:00Z"), restored.getCreatedAt(), "kept, truncated to seconds");
        assertEquals("ESCALATED", restored.getState().name());
        assertEquals(List.of(true, false, true), restored.getResponsePlan().getDone());
    }

    @Test
    @DisplayName("The snapshot survives a JSON write/read with the application's mapper")
    void jsonRoundTrip() throws Exception {
        Case original = fullCase();
        original.close("benign", "lab");

        String json = JSON.writeValueAsString(original.snapshot());
        Case restored = Case.fromSnapshot(JSON.readValue(json, Case.Snapshot.class), LATER);

        assertEquals(original.snapshot(), restored.snapshot());
        assertTrue(restored.isClosed());
        assertEquals(Verdict.BENIGN, restored.getResolution());
        assertTrue(json.contains("\"createdAt\":\"2026-10-30T12:00:00Z\""), "ISO-8601, not epoch numbers");
    }

    @Test
    @DisplayName("A snapshot is a copy: later changes to the case do not leak into it")
    void snapshotIsDetached() {
        Case c = fullCase();
        Case.Snapshot before = c.snapshot();

        c.addNote("another");
        c.getResponsePlan().markDone(1);
        c.close("tp", "done");

        assertEquals(1, before.notes().size());
        assertEquals(List.of(true, false, true), before.responseDone());
        assertEquals("ESCALATED", before.state());
        assertNull(before.resolution());
        assertNotEquals(before, c.snapshot());
    }

    @Test
    @DisplayName("Changes made after restoring use the new clock and are appended to the restored history")
    void restoredCaseRecordsWithItsOwnClock() {
        Case restored = Case.fromSnapshot(fullCase().snapshot(), LATER);
        int size = restored.getHistory().size();

        restored.close("fp", "test traffic");

        assertEquals(size + 1, restored.getHistory().size());
        assertEquals("[2026-11-02T08:00:00Z] Closed as FALSE_POSITIVE: test traffic",
                restored.getHistory().get(size));
    }

    @Test
    @DisplayName("Missing optional parts restore as defaults: LOW severity, NEW state, no plan, empty lists")
    void minimalSnapshotUsesDefaults() {
        Case.Snapshot s = new Case.Snapshot("CASE-0001", "t", Instant.parse("2026-10-30T12:00:00Z"), null, 0,
                List.of(finding()), null, null, null, null, null, null, null, null, null);

        Case c = Case.fromSnapshot(s);

        assertEquals(Severity.LOW, c.getSeverity());
        assertEquals("NEW", c.getState().name());
        assertNull(c.getResponsePlan());
        assertEquals(List.of(), c.getIocs());
        assertEquals(List.of(), c.getTechniques());
        assertEquals(List.of(), c.getNotes());
        assertEquals(List.of(), c.getHistory());
        assertNull(c.getVerdict());
        assertNull(c.getResolution());
    }

    @Test
    @DisplayName("Extra or missing done flags are tolerated: only the flags that match a step are applied")
    void doneFlagsAreMatchedToSteps() {
        Case.Snapshot extra = new Case.Snapshot("CASE-0001", "t", Instant.parse("2026-10-30T12:00:00Z"),
                Severity.HIGH, 60, List.of(finding()), null, null, null, List.of("a", "b"),
                List.of(true, true, true, true), null, null, "INVESTIGATING", null);
        Case.Snapshot fewer = new Case.Snapshot("CASE-0001", "t", Instant.parse("2026-10-30T12:00:00Z"),
                Severity.HIGH, 60, List.of(finding()), null, null, null, List.of("a", "b"),
                Arrays.asList(null, true), null, null, "INVESTIGATING", null);

        assertEquals(List.of(true, true), Case.fromSnapshot(extra).getResponsePlan().getDone());
        assertEquals(List.of(false, true), Case.fromSnapshot(fewer).getResponsePlan().getDone());
    }

    @ParameterizedTest
    @ValueSource(strings = {"id", "title", "createdAt", "findings-null", "findings-empty", "findings-null-entry"})
    @DisplayName("A snapshot without its required parts is rejected instead of producing a broken case")
    void invalidSnapshotsAreRejected(String broken) {
        String id = broken.equals("id") ? null : "CASE-0001";
        String title = broken.equals("title") ? null : "t";
        Instant created = broken.equals("createdAt") ? null : Instant.parse("2026-10-30T12:00:00Z");
        List<Finding> findings = switch (broken) {
            case "findings-null" -> null;
            case "findings-empty" -> List.of();
            case "findings-null-entry" -> Arrays.asList(finding(), null);
            default -> List.of(finding());
        };
        Case.Snapshot s = new Case.Snapshot(id, title, created, Severity.LOW, 0, findings,
                null, null, null, null, null, null, null, "NEW", null);

        assertThrows(RuntimeException.class, () -> Case.fromSnapshot(s));
        assertThrows(NullPointerException.class, () -> Case.fromSnapshot(null));
        assertThrows(NullPointerException.class, () -> Case.fromSnapshot(fullCase().snapshot(), null));
    }
}
