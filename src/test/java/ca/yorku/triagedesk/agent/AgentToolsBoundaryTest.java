package ca.yorku.triagedesk.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Ioc;
import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.intel.EnrichmentService;
import ca.yorku.triagedesk.intel.IntelResult;
import ca.yorku.triagedesk.intel.ThreatIntelProvider;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Boundary and invalid-input tests of the agent's tools, their argument parsing and the registry. */
class AgentToolsBoundaryTest {

    @TempDir
    Path dataDir;

    private SearchEventsTool search;
    private CountByTool countBy;

    @BeforeEach
    void setUp() {
        EventStore store = new EventStore(dataDir);
        store.addEvents(SampleData.all());
        search = new SearchEventsTool(store);
        countBy = new CountByTool(store);
    }

    private static JsonNode json(String s) throws Exception {
        return Json.mapper().readTree(s);
    }

    // ---- BatchScopedTool (Decorator, F04) ------------------------------------------------------

    @ParameterizedTest(name = "model sends batchId {0}")
    @ValueSource(strings = {"\"alerts.json\"", "\"*\"", "\"\"", "null", "42"})
    @DisplayName("Whatever batchId the model sends, the scoped search only returns events of the chosen file")
    void scopedSearchIgnoresTheModelsBatchId(String modelBatchId) throws Exception {
        BatchScopedTool scoped = new BatchScopedTool(search, "auth.log");

        JsonNode r = json(scoped.execute("{\"batchId\":" + modelBatchId + ",\"limit\":50}"));

        assertEquals(35, r.path("total").asInt(), "auth.log has 35 events");
        assertTrue(r.path("events").size() > 0);
        for (JsonNode e : r.path("events")) {
            assertTrue(e.path("id").asText().startsWith("auth.log:"), e.toString());
        }
    }

    @Test
    @DisplayName("The scoped count_by also stays in the file, and its other filters still apply")
    void scopedCountStaysInTheFile() throws Exception {
        BatchScopedTool scoped = new BatchScopedTool(countBy, "access.log");

        JsonNode all = json(scoped.execute("{\"field\":\"batchId\",\"batchId\":\"auth.log\"}"));
        JsonNode filtered = json(scoped.execute("{\"field\":\"status\",\"srcIp\":\"198.51.100.23\"}"));

        assertEquals(Map.of("access.log", 51), Json.mapper().convertValue(all.path("counts"), Map.class));
        assertEquals(37, filtered.path("counts").path("404").asInt());
    }

    @Test
    @DisplayName("The scoped tool rejects arguments that are not a JSON object, like the tool it wraps")
    void scopedToolRejectsInvalidArguments() {
        BatchScopedTool scoped = new BatchScopedTool(search, "auth.log");

        assertTrue(assertThrows(IllegalArgumentException.class, () -> scoped.execute("{oops"))
                .getMessage().startsWith("Arguments are not valid JSON"));
        assertEquals("Arguments must be a JSON object",
                assertThrows(IllegalArgumentException.class, () -> scoped.execute("[\"auth.log\"]")).getMessage());
        assertThrows(NullPointerException.class, () -> new BatchScopedTool(search, null));
        assertThrows(NullPointerException.class, () -> new BatchScopedTool(null, "auth.log"));
    }

    @Test
    @DisplayName("The scoped schema hides batchId but keeps every other filter; an unreadable schema is passed through")
    void scopedSchemaHidesOnlyTheBatchId() throws Exception {
        JsonNode props = json(new BatchScopedTool(search, "auth.log").parameters()).path("properties");
        JsonNode original = json(search.parameters()).path("properties");

        assertFalse(props.has("batchId"));
        assertEquals(original.size() - 1, props.size());
        assertTrue(props.has("srcIp") && props.has("limit"));

        Tool odd = new Tool() {
            public String name() { return "odd"; }
            public String description() { return "d"; }
            public String parameters() { return "not a schema"; }
            public String execute(String a) { return a; }
        };
        assertEquals("not a schema", new BatchScopedTool(odd, "f").parameters());
    }

    // ---- search_events --------------------------------------------------------------------------

    @Test
    @DisplayName("An unknown search_events filter is an error that lists every allowed filter")
    void unknownSearchFilterListsTheAllowedOnes() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> search.execute("{\"ip\":\"203.0.113.7\"}"));

        assertTrue(e.getMessage().startsWith("Unknown search criterion 'ip'"), e.getMessage());
        for (String allowed : List.of("batchId", "source", "host", "user", "srcIp", "category", "ruleId",
                "text", "since", "until", "minLevel")) {
            assertTrue(e.getMessage().contains(allowed), "missing " + allowed + " in: " + e.getMessage());
        }
    }

    @ParameterizedTest(name = "limit {0} -> {1} returned")
    @CsvSource({
            "'',      20",
            "'\"\"',  20",
            "0,       1",
            "-3,      1",
            "1,       1",
            "2.9,     2",
            "'\"7\"', 7",
            "49,      49",
            "50,      50",
            "51,      50",
            "1e9,     50"})
    @DisplayName("search_events limit: default 20, clamped to [1, 50], numbers given as text accepted")
    void searchLimitBoundaries(String limitJson, int expected) throws Exception {
        String args = limitJson.isEmpty() ? "{}" : "{\"limit\":" + limitJson + "}";

        JsonNode r = json(search.execute(args));

        assertEquals(SampleData.all().size(), r.path("total").asInt(), "the limit never changes the total");
        assertEquals(expected, r.path("returned").asInt());
        assertEquals(expected, r.path("events").size());
    }

    @Test
    @DisplayName("Blank filter values are ignored, not matched literally")
    void blankFiltersAreIgnored() throws Exception {
        JsonNode r = json(search.execute("{\"srcIp\":\"  \",\"user\":null,\"limit\":1}"));

        assertEquals(SampleData.all().size(), r.path("total").asInt());
    }

    // ---- count_by --------------------------------------------------------------------------------

    @ParameterizedTest(name = "top {0} -> {1} groups")
    @CsvSource({"0, 1", "1, 1", "2, 2", "25, 3", "26, 3", "'', 3"})
    @DisplayName("count_by top is clamped to [1, 25] but totals always count every group")
    void countByTopBoundaries(String top, int expectedGroups) throws Exception {
        String args = "{\"field\":\"  srcIp \",\"category\":\"auth_failure\",\"source\":\"auth\""
                + (top.isEmpty() ? "" : ",\"top\":" + top) + "}";

        JsonNode r = json(countBy.execute(args));

        assertEquals("srcIp", r.path("field").asText(), "the field name is trimmed");
        assertEquals(expectedGroups, r.path("counts").size());
        assertEquals(17, r.path("eventsCounted").asInt());
        assertEquals(3, r.path("distinctValues").asInt());
    }

    @Test
    @DisplayName("count_by with an unknown field says so instead of looking like 'no events'")
    void countByUnknownFieldIsExplained() throws Exception {
        JsonNode r = json(countBy.execute("{\"field\":\"ip\"}"));

        assertEquals(0, r.path("eventsCounted").asInt());
        assertEquals(0, r.path("counts").size());
        String note = r.path("note").asText();
        assertTrue(note.startsWith("No matching event has a value for 'ip'."), r.toString());
        assertTrue(note.contains("srcIp"), "the note names the real field: " + note);
    }

    @Test
    @DisplayName("count_by on a known field or a real attribute with no matches has no note")
    void countByEmptyButValidFieldHasNoNote() throws Exception {
        JsonNode core = json(countBy.execute("{\"field\":\"srcIp\",\"user\":\"nobody-at-all\"}"));
        JsonNode attribute = json(countBy.execute("{\"field\":\"status\",\"source\":\"apache\"}"));

        assertEquals(0, core.path("eventsCounted").asInt());
        assertFalse(core.has("note"));
        assertTrue(attribute.path("eventsCounted").asInt() > 0);
        assertFalse(attribute.has("note"));
    }

    @Test
    @DisplayName("count_by rejects an unknown filter the same way as search_events")
    void countByUnknownFilterIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> countBy.execute("{\"field\":\"srcIp\",\"limit\":5}"));

        assertTrue(e.getMessage().startsWith("Unknown search criterion 'limit'"), e.getMessage());
    }

    // ---- ToolArgs -------------------------------------------------------------------------------

    @Test
    @DisplayName("ToolArgs turns numbers and booleans into text, drops nulls and treats empty input as no arguments")
    void toolArgsConversions() {
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("srcIp", "203.0.113.7");
        expected.put("minLevel", "10");
        expected.put("ratio", "0.5");
        expected.put("flag", "true");

        assertEquals(expected, ToolArgs.parse("{\"srcIp\":\"203.0.113.7\",\"minLevel\":10,\"ratio\":0.5,\"flag\":true,\"user\":null}"));
        assertEquals(Map.of(), ToolArgs.parse(null));
        assertEquals(Map.of(), ToolArgs.parse("   "));
        assertEquals(Map.of(), ToolArgs.parse("{}"));
        assertThrows(IllegalArgumentException.class, () -> ToolArgs.parse("null"));
        assertThrows(IllegalArgumentException.class, () -> ToolArgs.parse("7"));
    }

    static Stream<Arguments> takeIntCases() {
        return Stream.of(
                Arguments.of(null, 20), Arguments.of("", 20), Arguments.of("  ", 20),
                Arguments.of("0", 1), Arguments.of("-1", 1), Arguments.of("1", 1), Arguments.of(" 30 ", 30),
                Arguments.of("50", 50), Arguments.of("51", 50), Arguments.of("49.99", 49),
                Arguments.of("NaN", 1), Arguments.of("Infinity", 50), Arguments.of("-Infinity", 1));
    }

    @ParameterizedTest(name = "\"{0}\" -> {1}")
    @MethodSource("takeIntCases")
    @DisplayName("ToolArgs.takeInt clamps to [1, max], uses the default for missing values and removes the key")
    void takeIntBoundaries(String value, int expected) {
        Map<String, String> args = new LinkedHashMap<>();
        if (value != null) {
            args.put("limit", value);
        }
        args.put("srcIp", "x");

        assertEquals(expected, ToolArgs.takeInt(args, "limit", 20, 50));
        assertEquals(Map.of("srcIp", "x"), args, "the key is removed so it is not taken for a filter");
    }

    // ---- lookup_ioc ----------------------------------------------------------------------------

    /** A provider that rates every IP 80 and records what it was asked. */
    private static final class FakeProvider implements ThreatIntelProvider {
        final List<String> asked = new ArrayList<>();
        public String name() { return "FakeIntel"; }
        public boolean supports(String type) { return Ioc.IP.equals(type); }
        public IntelResult lookup(String type, String value) {
            asked.add(value);
            return new IntelResult(80, "reported 12 times");
        }
    }

    @Test
    @DisplayName("lookup_ioc requires a value, never sends private IPs out, and reports a null score when unrated")
    void lookupIocValidationAndPrivacy() throws Exception {
        FakeProvider provider = new FakeProvider();
        LookupIocTool tool = new LookupIocTool(new EnrichmentService(List.of(provider), null, Clock.systemUTC()));

        for (String args : List.of("{}", "{\"value\":\"  \"}", "{\"value\":null}")) {
            assertTrue(assertThrows(IllegalArgumentException.class, () -> tool.execute(args))
                    .getMessage().startsWith("'value' is required"), args);
        }
        JsonNode priv = json(tool.execute("{\"value\":\" 10.0.0.5 \"}"));
        JsonNode pub = json(tool.execute("{\"value\":\"203.0.113.7\"}"));
        JsonNode domain = json(tool.execute("{\"value\":\"evil.example\"}"));

        assertTrue(priv.path("score").isNull());
        assertEquals("10.0.0.5", priv.path("value").asText(), "the value is trimmed");
        assertEquals(80, pub.path("score").asInt());
        assertTrue(pub.path("source").asText().contains("reported 12 times"));
        assertTrue(domain.path("score").isNull(), "no provider rates domains");
        assertEquals(List.of("203.0.113.7"), provider.asked, "only the public IP was sent to the provider");
    }

    // ---- ToolRegistry ----------------------------------------------------------------------------

    @Test
    @DisplayName("Registry specs follow the requested order; unknown names and broken schemas are reported")
    void registrySpecsOrderAndErrors() throws Exception {
        Tool broken = new Tool() {
            public String name() { return "broken"; }
            public String description() { return "d"; }
            public String parameters() { return "{not json"; }
            public String execute(String a) { return a; }
        };
        ToolRegistry registry = new ToolRegistry().register(search).register(countBy).register(broken);

        List<String> specs = registry.specs(List.of(CountByTool.NAME, SearchEventsTool.NAME));
        assertEquals("count_by", json(specs.get(0)).path("name").asText());
        assertEquals("search_events", json(specs.get(1)).path("name").asText());
        assertEquals(List.of(), registry.specs(List.of()));

        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class, () -> registry.specs(List.of("nmap")));
        assertEquals("Unknown tool 'nmap'. Available: search_events, count_by, broken", unknown.getMessage());
        IllegalStateException bad = assertThrows(IllegalStateException.class, () -> registry.specs(List.of("broken")));
        assertEquals("Tool broken has an invalid parameter schema", bad.getMessage());
        assertFalse(registry.has("Search_Events"), "tool names are case-sensitive");
    }
}
