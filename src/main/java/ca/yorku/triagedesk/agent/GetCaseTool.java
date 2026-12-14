package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.casemgmt.CaseManager;
import ca.yorku.triagedesk.domain.Case;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

public final class GetCaseTool implements Tool {
    private final CaseManager cases;

    public GetCaseTool(CaseManager cases) {
        this.cases = cases;
    }

    @Override
    public String name() { return "get_case"; }

    @Override
    public String description() { return "Read a detected case's findings, IOCs, techniques, verdict, notes and history."; }

    @Override
    public String parameters() {
        return """
                {"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}
                """;
    }

    @Override
    public String execute(String argsJson) {
        String id = ToolArgs.parse(argsJson).getOrDefault("id", "").strip();
        Case c;
        try {
            c = cases.getCase(id);
        } catch (IllegalArgumentException error) {
            String validIds = cases.listCases().stream().map(Case::getId).collect(Collectors.joining(", "));
            throw new IllegalArgumentException("Unknown case ID '" + id + "'. Valid IDs: " + validIds);
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("case", CaseSummary.from(c));
        details.put("findings", SocAgent.findingFacts(c));
        details.put("iocs", c.getIocs());
        details.put("techniques", c.getTechniques());
        details.put("verdict", c.getVerdict());
        details.put("resolution", c.getResolution());
        details.put("notes", c.getNotes());
        details.put("history", c.getHistory());
        return EventToolSupport.toJson(details);
    }
}
