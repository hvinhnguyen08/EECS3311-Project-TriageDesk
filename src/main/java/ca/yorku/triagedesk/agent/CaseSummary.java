package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.domain.Case;

record CaseSummary(String id, String title, String severity, String status, int priority, int findingCount) {
    static CaseSummary from(Case c) {
        return new CaseSummary(c.getId(), c.getTitle(), c.getSeverity().name(), c.getState().name(),
                c.getPriority(), c.getFindings().size());
    }
}
