package ca.yorku.triagedesk.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.SecurityEvent;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Re-import, every search criterion and its boundaries, countBy, and persistence of the event store. */
class EventStoreBoundaryTest {

    private static final Instant T0 = Instant.parse("2026-10-28T09:00:00Z");

    @TempDir
    Path dataDir;

    private EventStore store;

    @BeforeEach
    void setUp() {
        store = new EventStore(dataDir);
    }

    /** e1..e4 in a.log one minute apart, e5 in b.log; each differs in every searchable field. */
    private void addFixture() {
        store.addEvents(List.of(
                ev("a.log", 1, 0, "auth", "web01", "root", "203.0.113.7", SecurityEvent.AUTH_FAILURE, "5710", 5,
                        "Failed password for root", Map.of("status", "404", "fullLog", "sshd: Hydra attempt")),
                ev("a.log", 2, 1, "auth", "web01", "root", "203.0.113.7", SecurityEvent.AUTH_FAILURE, "5710", 10,
                        "Failed password for root", Map.of("status", "404")),
                ev("a.log", 3, 2, "auth", "WEB01", "alice", "2001:db8::7", SecurityEvent.AUTH_SUCCESS, "5715", 3,
                        "Accepted publickey for alice", Map.of("status", "200")),
                ev("a.log", 4, 3, "auth", "db01", null, null, SecurityEvent.PRIVILEGE, null, 0,
                        "sudo command", Map.of())));
        store.addEvents(List.of(
                ev("b.log", 1, 4, "apache", "shop", null, "198.51.100.23", SecurityEvent.WEB_REQUEST, null, 0,
                        "GET /admin HTTP/1.1 404", Map.of("status", "404", "path", "/admin"))));
    }

    private static SecurityEvent ev(String batch, int n, int minutes, String source, String host, String user,
                                    String ip, String category, String ruleId, int level, String message,
                                    Map<String, String> attributes) {
        SecurityEvent.Builder b = SecurityEvent.builder(batch + ":" + n, batch, T0.plusSeconds(60L * minutes))
                .source(source).host(host).user(user).srcIp(ip).category(category).ruleId(ruleId)
                .ruleLevel(level).message(message);
        attributes.forEach(b::attribute);
        return b.build();
    }

    private List<String> ids(Map<String, String> criteria) {
        return store.search(criteria).stream().map(SecurityEvent::id).toList();
    }

    private static Map<String, String> criteria(String... keyValues) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            m.put(keyValues[i], keyValues[i + 1]);
        }
        return m;
    }

    // ---- C7 re-import -------------------------------------------------------------------------

    @Test
    @DisplayName("Re-importing a batch replaces only its events, other batches are untouched, also after a reload")
    void reimportReplacesOnlyThatBatch() {
        addFixture();

        store.addEvents(List.of(ev("a.log", 1, 9, "auth", "web02", "eve", "10.0.0.9", SecurityEvent.OTHER, null, 0,
                "new content", Map.of())));

        assertEquals(List.of("b.log:1", "a.log:1"), store.all().stream().map(SecurityEvent::id).toList());
        assertEquals("web02", store.getBatch("a.log").get(0).host());

        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();
        assertEquals(store.all(), reloaded.all());
    }

    @Test
    @DisplayName("Importing the same batch twice in a row gives the same events, not duplicates")
    void importingTheSameBatchTwiceDoesNotDuplicate() {
        addFixture();
        List<SecurityEvent> a = store.getBatch("a.log");

        store.addEvents(a);
        store.addEvents(a);

        assertEquals(5, store.size());
        assertEquals(List.of("b.log", "a.log"), store.batchIds());
    }

    @Test
    @DisplayName("One addEvents call with two batches replaces both of them")
    void addingSeveralBatchesAtOnceReplacesEach() {
        addFixture();
        store.addEvents(List.of(
                ev("a.log", 7, 0, "auth", "h", null, null, SecurityEvent.OTHER, null, 0, "x", Map.of()),
                ev("b.log", 7, 0, "apache", "h", null, null, SecurityEvent.OTHER, null, 0, "y", Map.of())));
        assertEquals(List.of("a.log:7", "b.log:7"), store.all().stream().map(SecurityEvent::id).toList());
    }

    @Test
    @DisplayName("Adding null or an empty list changes nothing and creates no file")
    void addingNothingIsANoOp() {
        store.addEvents(null);
        store.addEvents(List.of());
        assertEquals(0, store.size());
        assertFalse(Files.exists(dataDir.resolve(EventStore.FILE_NAME)));
    }

    // ---- search criteria ----------------------------------------------------------------------

    @ParameterizedTest(name = "[{index}] {0}={1} -> {2}")
    @CsvSource(delimiter = '|', value = {
        "batchId  | b.log          | b.log:1",
        "batchId  | A.LOG          | a.log:1 a.log:2 a.log:3 a.log:4",
        "source   | apache         | b.log:1",
        "host     | web01          | a.log:1 a.log:2 a.log:3",
        "user     | ALICE          | a.log:3",
        "srcIp    | 203.0.113.7    | a.log:1 a.log:2",
        "srcIp    | 2001:DB8::7    | a.log:3",
        "category | privilege      | a.log:4",
        "ruleId   | 5715           | a.log:3",
        "ruleId   | 9999           | ''",
        "text     | failed PASSWORD | a.log:1 a.log:2",
        "text     | hydra          | a.log:1",
        "text     | /admin         | b.log:1",
        "minLevel | 5              | a.log:1 a.log:2",
        "minLevel | 0              | a.log:1 a.log:2 a.log:3 a.log:4 b.log:1",
        "minLevel | 11             | ''",
        "minLevel | -1             | a.log:1 a.log:2 a.log:3 a.log:4 b.log:1"
    })
    @DisplayName("Each search filter on its own (exact, case-insensitive; text also searches fullLog; minLevel inclusive)")
    void eachSearchFilter(String key, String value, String expectedIds) {
        addFixture();
        List<String> expected = expectedIds.isEmpty() ? List.of() : Arrays.asList(expectedIds.split(" "));
        assertEquals(expected, ids(criteria(key, value)));
    }

    @Test
    @DisplayName("Filters are combined with AND; values are trimmed")
    void filtersAreCombinedWithAnd() {
        addFixture();
        assertEquals(List.of("a.log:2"), ids(criteria("srcIp", " 203.0.113.7 ", "minLevel", "6", "category", "auth_failure")));
        assertEquals(List.of(), ids(criteria("user", "root", "source", "apache")));
    }

    @Test
    @DisplayName("Events without a value for a field never match that field")
    void missingFieldNeverMatches() {
        addFixture();
        assertEquals(List.of(), ids(criteria("ruleId", "null")));
        assertEquals(List.of("a.log:1", "a.log:2"), ids(criteria("user", "root")));
    }

    @Test
    @DisplayName("since is inclusive: an event exactly at 'since' is returned")
    void sinceIsInclusive() {
        addFixture();
        assertEquals(List.of("a.log:3", "a.log:4", "b.log:1"), ids(criteria("since", "2026-10-28T09:02:00Z")));
        assertEquals(List.of("a.log:4", "b.log:1"), ids(criteria("since", "2026-10-28T09:02:00.000000001Z")));
    }

    @Test
    @DisplayName("until is inclusive: an event exactly at 'until' is returned")
    void untilIsInclusive() {
        addFixture();
        assertEquals(List.of("a.log:1", "a.log:2", "a.log:3"), ids(criteria("until", "2026-10-28T09:02:00Z")));
        assertEquals(List.of("a.log:1", "a.log:2"), ids(criteria("until", "2026-10-28T09:01:59.999Z")));
    }

    @Test
    @DisplayName("since == until selects exactly the events at that instant; since > until selects none")
    void sinceEqualsUntilAndInvertedRange() {
        addFixture();
        assertEquals(List.of("a.log:2"), ids(criteria("since", "2026-10-28T09:01:00Z", "until", "2026-10-28T09:01:00Z")));
        assertEquals(List.of(), ids(criteria("since", "2026-10-28T09:03:00Z", "until", "2026-10-28T09:01:00Z")));
    }

    @Test
    @DisplayName("since/until accept an ISO-8601 offset as well as Z")
    void timeFiltersAcceptOffsets() {
        addFixture();
        assertEquals(ids(criteria("since", "2026-10-28T09:03:00Z")), ids(criteria("since", "2026-10-28T05:03:00-04:00")));
    }

    @ParameterizedTest(name = "[{index}] {0}={1}")
    @CsvSource(delimiter = '|', value = {
        "since    | yesterday",
        "until    | 2026-10-28 09:00",
        "since    | 2026-10-28",
        "until    | 2026-10-28T25:00:00Z",
        "minLevel | high",
        "minLevel | 5.5"
    })
    @DisplayName("Invalid since/until/minLevel values are rejected with a message naming the value")
    void invalidSpecialValuesAreRejected(String key, String value) {
        addFixture();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> store.search(criteria(key, value)));
        assertTrue(e.getMessage().contains(value), e.getMessage());
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {"hostname", "ip", "level", "SrcIp", "limit", "message"})
    @DisplayName("An unknown filter is rejected with a message listing every allowed filter (C7)")
    void unknownFilterIsRejectedWithTheAllowedList(String key) {
        addFixture();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> store.search(criteria(key, "x")));
        assertTrue(e.getMessage().contains("'" + key + "'"), e.getMessage());
        for (String allowed : EventStore.FIELDS) {
            assertTrue(e.getMessage().contains(allowed), "missing " + allowed + " in: " + e.getMessage());
        }
        for (String allowed : EventStore.SPECIAL_CRITERIA) {
            assertTrue(e.getMessage().contains(allowed), "missing " + allowed + " in: " + e.getMessage());
        }
    }

    @Test
    @DisplayName("null criteria, an empty map and blank values all mean 'no filter'")
    void nullEmptyAndBlankCriteriaMatchEverything() {
        addFixture();
        Map<String, String> blanks = new HashMap<>();
        blanks.put("host", "  ");
        blanks.put("user", null);
        blanks.put("since", "");
        assertEquals(5, store.search(null).size());
        assertEquals(5, store.search(Map.of()).size());
        assertEquals(5, store.search(blanks).size());
    }

    // ---- countBy ------------------------------------------------------------------------------

    @Test
    @DisplayName("countBy an event field: largest first, ties by value, case kept, events without a value skipped")
    void countByEventField() {
        addFixture();
        assertEquals(List.of(Map.entry("web01", 2), Map.entry("WEB01", 1), Map.entry("db01", 1), Map.entry("shop", 1)),
                List.copyOf(store.countBy("host", null).entrySet()));
        assertEquals(Map.of("root", 2, "alice", 1), store.countBy("user", Map.of()));
    }

    @Test
    @DisplayName("countBy an attribute, with search criteria applied first")
    void countByAttributeWithCriteria() {
        addFixture();
        assertEquals(List.of(Map.entry("404", 3), Map.entry("200", 1)), List.copyOf(store.countBy("status", null).entrySet()));
        assertEquals(Map.of("404", 2), store.countBy("status", criteria("category", "auth_failure")));
        assertEquals(Map.of("/admin", 1), store.countBy("path", null));
    }

    @Test
    @DisplayName("countBy an attribute no event has gives an empty result; a blank field is rejected")
    void countByUnknownAndBlankField() {
        addFixture();
        assertTrue(store.countBy("nonexistent", null).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> store.countBy(" ", null));
        assertThrows(IllegalArgumentException.class, () -> store.countBy(null, null));
        assertThrows(IllegalArgumentException.class, () -> store.countBy("host", criteria("bogus", "1")));
    }

    // ---- persistence --------------------------------------------------------------------------

    @Test
    @DisplayName("Every field (nanosecond time, MITRE IDs, attributes, unicode) survives a save and load")
    void persistenceRoundTripKeepsEveryField() {
        SecurityEvent full = SecurityEvent.builder("w:1", "w", Instant.parse("2026-10-28T09:15:52.871123456Z"))
                .source("wazuh").host("web01").user("rené").srcIp("2001:db8::7").message("line \"quoted\"\nnext é")
                .ruleId("5712").ruleLevel(10).mitreIds(List.of("T1110", "T1110.001")).category(SecurityEvent.AUTH_FAILURE)
                .attribute("groups", "syslog,sshd").attribute("fullLog", "x\ty").build();
        SecurityEvent sparse = SecurityEvent.builder("w:2", "w", T0).build();
        store.addEvents(List.of(full, sparse));

        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();

        assertEquals(List.of(full, sparse), reloaded.all());
        assertEquals(List.of("w"), reloaded.batchIds());
    }

    @Test
    @DisplayName("Calling load twice does not duplicate events")
    void loadIsIdempotent() {
        addFixture();
        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();
        reloaded.load();
        assertEquals(5, reloaded.size());
    }

    @Test
    @DisplayName("Corrupt lines in events.jsonl (garbage, truncated, missing id, wrong type) are skipped")
    void corruptLinesInTheStoreFileAreSkipped() throws IOException {
        addFixture();
        Path file = dataDir.resolve(EventStore.FILE_NAME);
        List<String> lines = new java.util.ArrayList<>(Files.readAllLines(file, StandardCharsets.UTF_8));
        lines.add(1, "not json at all");
        lines.add(3, "{}");
        lines.add(4, "[1,2,3]");
        lines.add(5, "{\"id\":\"x:1\",\"batchId\":\"x\",\"timestamp\":\"not a time\"}");
        lines.add(lines.get(6).substring(0, 40)); // last line cut off mid-write
        Files.write(file, lines, StandardCharsets.UTF_8);

        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();

        assertEquals(store.all(), reloaded.all());
    }

    @Test
    @DisplayName("Invalid UTF-8 bytes in events.jsonl do not stop the other events from loading")
    void invalidUtf8InTheStoreFileDoesNotCrashLoad() throws IOException {
        addFixture();
        Path file = dataDir.resolve(EventStore.FILE_NAME);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xFE, 'g', 'a', 'r', 'b', 'a', 'g', 'e', '\n'});
        out.writeBytes(Files.readAllBytes(file));
        Files.write(file, out.toByteArray());

        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();

        assertEquals(store.all(), reloaded.all());
    }

    @Test
    @DisplayName("After loading a file with a corrupt line, new imports are still appended and saved")
    void importAfterLoadingACorruptFileStillSaves() throws IOException {
        addFixture();
        Path file = dataDir.resolve(EventStore.FILE_NAME);
        Files.writeString(file, "garbage\n", StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.APPEND);

        EventStore reloaded = new EventStore(dataDir);
        reloaded.load();
        reloaded.addEvents(List.of(ev("c.log", 1, 9, "auth", "h", null, null, SecurityEvent.OTHER, null, 0, "m", Map.of())));

        EventStore third = new EventStore(dataDir);
        third.load();
        assertEquals(6, third.size());
        assertEquals(List.of("a.log", "b.log", "c.log"), third.batchIds());
    }
}
