package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.casemgmt.CaseManager;

public final class ListCasesTool implements Tool {
    private final CaseManager cases;

    public ListCasesTool(CaseManager cases) {
        this.cases = cases;
    }

    @Override
    public String name() { return "list_cases"; }

    @Override
    public String description() { return "List detected cases with their severity, status, priority and finding counts."; }

    @Override
    public String parameters() { return "{\"type\":\"object\",\"properties\":{}}"; }

    @Override
    public String execute(String argsJson) {
        ToolArgs.parse(argsJson);
        return EventToolSupport.toJson(cases.listCases().stream().map(CaseSummary::from).toList());
    }
}
