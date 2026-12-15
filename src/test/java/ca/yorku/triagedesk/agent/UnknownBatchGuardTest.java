package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Stage 3 improvement 4: in official KUMA run f4be2cb3 the agent called count_by with batchId "CASE-0002",
 * matched nothing and answered that the case had no source IPs. An unknown batchId is now an error that
 * tells the model what batchId means and how to reach a case's events.
 */
class UnknownBatchGuardTest {

    @TempDir
    Path dataDir;

    private EventStore store;

    @BeforeEach
    void load() {
        store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
    }

    @Test
    @DisplayName("count_by with a case ID as batchId fails with a corrective message")
    void countByRejectsCaseIdAsBatch() {
        var error = assertThrows(IllegalArgumentException.class,
                () -> new CountByTool(store).execute("{\"batchId\":\"CASE-0002\",\"field\":\"srcIp\"}"));
        assertTrue(error.getMessage().contains("Unknown batchId 'CASE-0002'"), error.getMessage());
        assertTrue(error.getMessage().contains("not a case ID"), error.getMessage());
        assertTrue(error.getMessage().contains("call get_case"), error.getMessage());
        for (String batch : store.batchIds()) {
            assertTrue(error.getMessage().contains(batch), error.getMessage());
        }
    }

    @Test
    @DisplayName("search_events with an unknown batchId fails instead of returning zero events")
    void searchRejectsUnknownBatch() {
        assertThrows(IllegalArgumentException.class,
                () -> new SearchEventsTool(store).execute("{\"batchId\":\"nope.log\"}"));
    }

    @Test
    @DisplayName("known batchIds (with stray spaces) and a blank batchId still work")
    void knownAndBlankBatchesStillWork() throws Exception {
        String batch = store.batchIds().get(0);
        var count = Json.mapper().readTree(
                new CountByTool(store).execute("{\"batchId\":\"" + batch + "\",\"field\":\"source\"}"));
        assertEquals(store.getBatch(batch).size(), count.path("eventsCounted").asInt());
        var all = Json.mapper().readTree(new SearchEventsTool(store).execute("{\"batchId\":\"\"}"));
        assertEquals(store.search(java.util.Map.of()).size(), all.path("total").asInt());
    }

    @Test
    @DisplayName("through the agent, the error reaches the model as an ERROR tool result")
    void agentSeesTheError() {
        var registry = new ToolRegistry();
        registry.register(new CountByTool(store));
        var llm = new MockLlmClient(
                LlmReply.withToolCalls(new ToolCall("c1", CountByTool.NAME, "{\"batchId\":\"CASE-0002\",\"field\":\"srcIp\"}")),
                LlmReply.text("Corrected."));
        var result = new SocAgent(llm, registry, 4).converse(java.util.List.of(), "q", "ctx", AgentObserver.NONE);
        assertTrue(result.toolTrace().get(0).contains("ERROR: Unknown batchId 'CASE-0002'"), result.toolTrace().get(0));
    }
}
