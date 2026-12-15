package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.ingest.EventStore;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Argument schema and event formatting shared by search_events and count_by. */
final class EventToolSupport {

    private static final int MESSAGE_CHARS = 200;
    private static final List<String> SHOWN_ATTRIBUTES =
            List.of("status", "method", "path", "userAgent", "command", "denied", "groups", "file", "sha256");

    private EventToolSupport() {
    }

    /** The filter properties both tools accept; they map onto EventStore.search criteria. */
    static ObjectNode filterSchema() {
        ObjectNode schema = Json.mapper().createObjectNode();
        schema.put("type", "object");
        ObjectNode p = schema.putObject("properties");
        string(p, "batchId", "Imported file name, for example auth.log. Only set it (or source) when the user asks"
                + " about one file; questions about 'the data' or 'the most events' cover all files");
        ArrayNode sources = string(p, "source", "Log format").putArray("enum");
        sources.add("wazuh").add("auth").add("apache");
        string(p, "host", "Host name, for example web01");
        string(p, "user", "User account name");
        string(p, "srcIp", "Source IP address");
        ArrayNode categories = string(p, "category", "Normalised event type").putArray("enum");
        for (String c : List.of(SecurityEvent.AUTH_FAILURE, SecurityEvent.AUTH_SUCCESS, SecurityEvent.PRIVILEGE,
                SecurityEvent.WEB_REQUEST, SecurityEvent.ALERT, SecurityEvent.OTHER)) {
            categories.add(c);
        }
        string(p, "ruleId", "Wazuh rule ID");
        string(p, "text", "Case-insensitive text that must appear in the event message");
        string(p, "since", "Only events at or after this ISO-8601 time, for example 2026-10-28T09:00:00Z");
        string(p, "until", "Only events at or before this ISO-8601 time");
        integer(p, "minLevel", "Minimum Wazuh rule level");
        string(p, "status", "HTTP status code of a web request, for example 404 (exact match; use this, not text,"
                + " to count or find responses by status)");
        return schema;
    }

    /**
     * Rejects a batchId that is not an imported file. In official KUMA run f4be2cb3 the model passed a case ID
     * (batchId "CASE-0002"), matched nothing and reported "no source IPs"; an error that names the imported files
     * and the right way to reach a case's events lets the model correct the call instead.
     */
    static void requireKnownBatch(EventStore store, Map<String, String> criteria) {
        String batchId = criteria.get("batchId");
        if (batchId == null || batchId.isBlank()) {
            return;
        }
        List<String> known = store.batchIds();
        if (!known.contains(batchId.strip())) {
            throw new IllegalArgumentException("Unknown batchId '" + batchId.strip() + "'. batchId is an imported"
                    + " file name, one of " + known + ", not a case ID. To get a case's events, call get_case and"
                    + " filter by its srcIp, host or user (omit batchId to search all files).");
        }
    }

    /**
     * Login events are counted once. Wazuh alerts about SSH logins carry the same categories (auth_failure,
     * auth_success) as the auth.log lines they alert on, so a login question without a source counted some logins
     * twice (Stage 3 replay: 16 failed logins for 203.0.113.7 instead of 13). For those categories with no source or
     * batchId, the search is limited to auth.log and the returned note says how many Wazuh alerts were left out.
     *
     * @return a note for the tool result, or null when the criteria were not changed
     */
    static String countLoginsOnce(EventStore store, Map<String, String> criteria) {
        String category = criteria.get("category");
        if (category == null || criteria.containsKey("source") || criteria.containsKey("batchId")) {
            return null;
        }
        String c = category.strip().toLowerCase(java.util.Locale.ROOT);
        if (!c.equals(SecurityEvent.AUTH_FAILURE) && !c.equals(SecurityEvent.AUTH_SUCCESS)) {
            return null;
        }
        Map<String, String> alerts = new LinkedHashMap<>(criteria);
        alerts.put("source", "wazuh");
        int duplicates = store.search(alerts).size();
        criteria.put("source", "auth");
        return "Login events are counted from auth.log only (source auth). " + duplicates + " Wazuh alert(s) about"
                + " the same logins were left out to avoid counting them twice; add source wazuh to see them.";
    }

    static ObjectNode string(ObjectNode properties, String name, String description) {
        ObjectNode node = properties.putObject(name);
        node.put("type", "string");
        node.put("description", description);
        return node;
    }

    static ObjectNode integer(ObjectNode properties, String name, String description) {
        ObjectNode node = properties.putObject(name);
        node.put("type", "integer");
        node.put("description", description);
        return node;
    }

    /** A compact view of one event for the model: core fields, a shortened message and useful attributes. */
    static Map<String, Object> summarise(SecurityEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.id());
        m.put("time", e.timestamp().toString());
        m.put("source", e.source());
        putIfPresent(m, "host", e.host());
        putIfPresent(m, "user", e.user());
        putIfPresent(m, "srcIp", e.srcIp());
        m.put("category", e.category());
        putIfPresent(m, "ruleId", e.ruleId());
        if (e.ruleLevel() > 0) {
            m.put("level", e.ruleLevel());
        }
        if (!e.mitreIds().isEmpty()) {
            m.put("mitre", e.mitreIds());
        }
        String msg = e.message();
        m.put("message", msg.length() > MESSAGE_CHARS ? msg.substring(0, MESSAGE_CHARS) + "..." : msg);
        for (String a : SHOWN_ATTRIBUTES) {
            putIfPresent(m, a, e.attribute(a));
        }
        return m;
    }

    static String toJson(Object value) {
        try {
            return Json.mapper().writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Could not format tool result", e);
        }
    }

    private static void putIfPresent(Map<String, Object> m, String key, String value) {
        if (value != null) {
            m.put(key, value);
        }
    }
}
