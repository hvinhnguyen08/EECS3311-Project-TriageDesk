package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.ingest.EventStore;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Concrete command "search_events": finds imported events matching the filters. Receiver: EventStore. */
public class SearchEventsTool implements Tool {

    public static final String NAME = "search_events";
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_LIMIT = 50;
    static final int COUNT_GROUPS = 10;

    private final EventStore store;

    public SearchEventsTool(EventStore store) {
        this.store = store;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "Find imported log events that match all the given filters (oldest first). Returns the total number"
                + " of matches, exact counts per category, user and source IP over all matches (countsByCategory,"
                + " countsByUser, countsBySrcIp: report these numbers, never count the listed events yourself), and up"
                + " to 'limit' events with their time, host, user, source IP, category and message."
                + " Events on a host itself (sudo, file changes, rootcheck/syscheck alerts) have no srcIp, so filtering"
                + " by srcIp excludes them: search those by host or user.";
    }

    @Override
    public String parameters() {
        ObjectNode schema = EventToolSupport.filterSchema();
        EventToolSupport.integer((ObjectNode) schema.get("properties"), "limit",
                "Maximum number of events to return (default " + DEFAULT_LIMIT + ", max " + MAX_LIMIT + ")");
        return schema.toString();
    }

    @Override
    public String execute(String argsJson) {
        Map<String, String> criteria = ToolArgs.parse(argsJson);
        int limit = ToolArgs.takeInt(criteria, "limit", DEFAULT_LIMIT, MAX_LIMIT);
        EventToolSupport.requireKnownBatch(store, criteria);
        String loginNote = EventToolSupport.countLoginsOnce(store, criteria);
        List<SecurityEvent> matches = store.search(criteria);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", matches.size());
        if (loginNote != null) {
            result.put("scope", loginNote);
        }
        result.put("returned", Math.min(limit, matches.size()));
        // Exact counts over ALL matches, so the model never tallies the listed events itself. In the hosted retest
        // (run 4f8ebe8a) the agent counted failures per user from a 16-event list by hand and got every number wrong.
        result.put("countsByCategory", countBy(matches, SecurityEvent::category));
        result.put("countsByUser", countBy(matches, SecurityEvent::user));
        result.put("countsBySrcIp", countBy(matches, SecurityEvent::srcIp));
        result.put("events", matches.stream().limit(limit).map(EventToolSupport::summarise).toList());
        return EventToolSupport.toJson(result);
    }

    /** Count of matching events per value of one field, largest first; events without the field are skipped. */
    static Map<String, Integer> countBy(List<SecurityEvent> events, Function<SecurityEvent, String> field) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (SecurityEvent e : events) {
            String value = field.apply(e);
            if (value != null && !value.isBlank()) {
                counts.merge(value, 1, Integer::sum);
            }
        }
        Map<String, Integer> sorted = new LinkedHashMap<>();
        counts.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(COUNT_GROUPS)
                .forEach(e -> sorted.put(e.getKey(), e.getValue()));
        return sorted;
    }
}
