package ca.yorku.triagedesk.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.agent.CountByTool;
import ca.yorku.triagedesk.agent.SearchEventsTool;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The "status" search criterion (Stage 3 improvement 2). In the local behaviour check L03 the agent
 * counted 404 responses with a text search for "404", which also matched an event whose message
 * contains "404" elsewhere, and reported 38 instead of 37.
 */
class EventStoreStatusFilterTest {

    @TempDir
    Path dataDir;

    private EventStore store;

    @BeforeEach
    void load() {
        store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
    }

    @Test
    @DisplayName("status=404 for the scanner IP gives exactly the 37 not-found responses")
    void statusFilterCountsOnlyThatStatus() {
        assertEquals(37, store.search(Map.of("srcIp", "198.51.100.23", "status", "404")).size());
    }

    @Test
    @DisplayName("a text search for 404 over-counts, which is why the status filter exists")
    void textSearchForTheCodeOverCounts() {
        assertTrue(store.search(Map.of("srcIp", "198.51.100.23", "text", "404")).size() > 37);
    }

    @Test
    @DisplayName("status matches exactly and events without a status (non-web) never match")
    void statusIsExact() {
        assertEquals(0, store.search(Map.of("status", "40")).size());
        assertTrue(store.search(Map.of("status", "200")).stream().allMatch(e -> "200".equals(e.attribute("status"))));
        assertEquals(0, store.search(Map.of("source", "auth", "status", "404")).size());
    }

    @Test
    @DisplayName("search_events and count_by accept the status filter and advertise it in their schema")
    void toolsAcceptStatus() throws Exception {
        var search = Json.mapper().readTree(new SearchEventsTool(store).execute("{\"srcIp\":\"198.51.100.23\",\"status\":\"404\"}"));
        assertEquals(37, search.path("total").asInt());
        var count = Json.mapper().readTree(new CountByTool(store).execute("{\"field\":\"srcIp\",\"status\":\"404\"}"));
        assertEquals(37, count.path("counts").path("198.51.100.23").asInt());
        assertTrue(new SearchEventsTool(store).parameters().contains("\"status\""));
    }
}
