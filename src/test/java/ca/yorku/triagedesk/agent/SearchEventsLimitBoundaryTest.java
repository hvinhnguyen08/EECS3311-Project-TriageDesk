package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The result limit of search_events over the event store: clamped to [1, 50], default 20.
 * The event store itself has no limit; the cap lives in {@link SearchEventsTool}.
 */
class SearchEventsLimitBoundaryTest {

    private static final int EVENTS = 60;

    @TempDir
    Path dataDir;

    private SearchEventsTool tool;

    @BeforeEach
    void setUp() {
        EventStore store = new EventStore(dataDir);
        List<SecurityEvent> events = new ArrayList<>();
        Instant t0 = Instant.parse("2026-10-28T09:00:00Z");
        for (int i = 1; i <= EVENTS; i++) {
            events.add(SecurityEvent.builder("x:" + i, "x", t0.plusSeconds(i)).source("auth").host("web01")
                    .message("event " + i).build());
        }
        store.addEvents(events);
        tool = new SearchEventsTool(store);
    }

    private JsonNode run(String args) throws Exception {
        return Json.mapper().readTree(tool.execute(args));
    }

    @ParameterizedTest(name = "[{index}] limit {0} -> {1} returned")
    @CsvSource({
        "0,    1",
        "-5,   1",
        "1,    1",
        "2.9,  2",
        "49,   49",
        "50,   50",
        "51,   50",
        "1000, 50"
    })
    @DisplayName("limit is clamped to [1, 50]: 0 and negatives return 1 event, 51 and more return 50")
    void limitIsClampedBetweenOneAndFifty(String limit, int expectedReturned) throws Exception {
        JsonNode r = run("{\"host\":\"web01\",\"limit\":" + limit + "}");

        assertEquals(EVENTS, r.path("total").asInt(), "total counts every match, not just the returned ones");
        assertEquals(expectedReturned, r.path("returned").asInt());
        assertEquals(expectedReturned, r.path("events").size());
        assertEquals("event 1", r.path("events").get(0).path("message").asText(), "oldest first");
    }

    @Test
    @DisplayName("Without a limit (or with a blank or null one) 20 events are returned")
    void defaultLimitIsTwenty() throws Exception {
        assertEquals(SearchEventsTool.DEFAULT_LIMIT, run("{}").path("returned").asInt());
        assertEquals(20, run("{\"limit\":\"\"}").path("returned").asInt());
        assertEquals(20, run("{\"limit\":null}").path("returned").asInt());
    }

    @Test
    @DisplayName("A limit larger than the number of matches returns all matches")
    void limitAboveMatchCountReturnsAllMatches() throws Exception {
        JsonNode r = run("{\"text\":\"event 1\",\"limit\":50}");
        // "event 1", "event 10".."event 19": 11 matches
        assertEquals(11, r.path("total").asInt());
        assertEquals(11, r.path("returned").asInt());
    }

    @Test
    @DisplayName("A non-numeric limit is rejected with a clear message")
    void nonNumericLimitIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> tool.execute("{\"limit\":\"many\"}"));
        assertTrue(e.getMessage().contains("limit"), e.getMessage());
    }
}
