package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Stage 3 improvement 6: in the hosted retest (run 4f8ebe8a) the agent tallied failed logins per user from the
 * listed events by hand and reported wrong numbers. search_events now returns exact per-category, per-user and
 * per-IP counts over all matches, so the numbers come from code, not from the model.
 */
class SearchCountsSummaryTest {

    @TempDir
    Path dataDir;

    private SearchEventsTool search;

    @BeforeEach
    void load() {
        EventStore store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
        search = new SearchEventsTool(store);
    }

    private JsonNode run(String args) throws Exception {
        return Json.mapper().readTree(search.execute(args));
    }

    @Test
    @DisplayName("SSH failures from 203.0.113.7: per-user counts are root 4, admin 2, oracle 1, deploy 6")
    void perUserCountsForTheBruteForce() throws Exception {
        JsonNode r = run("{\"srcIp\":\"203.0.113.7\",\"source\":\"auth\",\"category\":\"auth_failure\",\"limit\":1}");
        assertEquals(13, r.path("total").asInt());
        JsonNode users = r.path("countsByUser");
        assertEquals(4, users.path("root").asInt());
        assertEquals(2, users.path("admin").asInt());
        assertEquals(1, users.path("oracle").asInt());
        assertEquals(6, users.path("deploy").asInt());
        assertEquals(13, r.path("countsBySrcIp").path("203.0.113.7").asInt());
        assertEquals(13, r.path("countsByCategory").path("auth_failure").asInt());
    }

    @Test
    @DisplayName("counts cover all matches, not just the returned page, and are sorted largest first")
    void countsCoverAllMatchesSorted() throws Exception {
        JsonNode r = run("{\"limit\":1}");
        assertEquals(1, r.path("returned").asInt());
        int sum = 0;
        List<Integer> values = new ArrayList<>();
        for (JsonNode v : r.path("countsByCategory")) {
            sum += v.asInt();
            values.add(v.asInt());
        }
        assertEquals(r.path("total").asInt(), sum, "every event has a category");
        for (int i = 1; i < values.size(); i++) {
            assertTrue(values.get(i - 1) >= values.get(i), "largest first: " + values);
        }
        assertTrue(r.path("countsBySrcIp").size() <= SearchEventsTool.COUNT_GROUPS);
    }

    @Test
    @DisplayName("no matches gives empty count objects and the description tells the model to use them")
    void emptyAndDescribed() throws Exception {
        JsonNode r = run("{\"host\":\"no-such-host\"}");
        assertEquals(0, r.path("total").asInt());
        assertEquals(0, r.path("countsByUser").size());
        assertTrue(search.description().contains("never count the listed events yourself"));
    }
}
