package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Stage 3 improvement 8: Wazuh alerts about SSH logins share the auth_failure/auth_success categories with the
 * auth.log lines they alert on. In the replay of hosted retest R2 the agent counted 16 failed logins for
 * 203.0.113.7 on web01 instead of 13. Login categories without a source are now counted from auth.log only.
 */
class LoginCountScopeTest {

    @TempDir
    Path dataDir;

    private EventStore store;

    @BeforeEach
    void load() {
        store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
    }

    private JsonNode count(String args) throws Exception {
        return Json.mapper().readTree(new CountByTool(store).execute(args));
    }

    private JsonNode search(String args) throws Exception {
        return Json.mapper().readTree(new SearchEventsTool(store).execute(args));
    }

    @Test
    @DisplayName("failed logins on web01 by IP: 203.0.113.7 has 13, not 16, and the note names the left-out alerts")
    void failedLoginsCountedOnce() throws Exception {
        JsonNode r = count("{\"host\":\"web01\",\"category\":\"auth_failure\",\"field\":\"srcIp\"}");
        assertEquals(13, r.path("counts").path("203.0.113.7").asInt());
        assertEquals(17, r.path("eventsCounted").asInt());
        assertTrue(r.path("scope").asText().contains("auth.log only"), r.toString());
        assertTrue(r.path("scope").asText().startsWith("Login events"), r.toString());
    }

    @Test
    @DisplayName("search_events applies the same scope: 13 failures for 203.0.113.7, case-insensitive category")
    void searchCountsLoginsOnce() throws Exception {
        JsonNode r = search("{\"srcIp\":\"203.0.113.7\",\"category\":\"AUTH_FAILURE\",\"limit\":1}");
        assertEquals(13, r.path("total").asInt());
        assertEquals(13, r.path("countsByUser").path("root").asInt() + r.path("countsByUser").path("admin").asInt()
                + r.path("countsByUser").path("oracle").asInt() + r.path("countsByUser").path("deploy").asInt());
        assertTrue(r.has("scope"));
    }

    @Test
    @DisplayName("an explicit source or batchId, or a non-login category, is left unchanged and has no note")
    void explicitScopeIsRespected() throws Exception {
        JsonNode wazuh = count("{\"source\":\"wazuh\",\"category\":\"auth_failure\",\"field\":\"srcIp\"}");
        assertTrue(wazuh.path("eventsCounted").asInt() > 0, "the Wazuh login alerts are still reachable");
        assertFalse(wazuh.has("scope"));
        JsonNode web = search("{\"category\":\"web_request\",\"limit\":1}");
        assertFalse(web.has("scope"));
        JsonNode batch = search("{\"batchId\":\"auth.log\",\"category\":\"auth_failure\",\"limit\":1}");
        assertFalse(batch.has("scope"));
    }
}
