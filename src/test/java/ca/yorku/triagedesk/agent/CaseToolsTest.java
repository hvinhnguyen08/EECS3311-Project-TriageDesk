package ca.yorku.triagedesk.agent;

import ca.yorku.triagedesk.casemgmt.CaseManager;
import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.detect.DetectionEngine;
import ca.yorku.triagedesk.testutil.SampleData;
import ca.yorku.triagedesk.util.Json;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class CaseToolsTest {
    @TempDir Path data;

    @Test
    void listsCasesAndReadsDetailsWithoutChangingTheCase() throws Exception {
        var cases = new CaseManager(data);
        var findings = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of())).runAll(SampleData.all());
        var created = cases.createCases(findings);
        var first = created.getFirst();
        cases.addNote(first.getId(), "Analyst note");
        var before = first.snapshot();

        var rows = Json.mapper().readTree(new ListCasesTool(cases).execute("{}"));
        assertEquals(created.size(), rows.size());
        var row = Json.mapper().valueToTree(CaseSummary.from(first));
        for (String key : List.of("id", "title", "severity", "status", "priority", "findingCount")) {
            assertTrue(row.hasNonNull(key), key);
        }
        assertTrue(java.util.stream.StreamSupport.stream(rows.spliterator(), false).anyMatch(row::equals));

        var get = new GetCaseTool(cases);
        var details = Json.mapper().readTree(get.execute("{\"id\":\"" + first.getId() + "\"}"));
        assertEquals(row, details.path("case"));
        assertEquals(first.getFindings().size(), details.path("findings").size());
        assertEquals(first.getNotes().getFirst(), details.path("notes").get(0).asText());
        assertFalse(details.path("history").isEmpty());
        for (String key : List.of("iocs", "techniques", "verdict")) {
            assertTrue(details.has(key), key);
        }
        assertEquals(before, first.snapshot());
        var error = assertThrows(IllegalArgumentException.class, () -> get.execute("{\"id\":\"unknown\"}"));
        for (var c : created) {
            assertTrue(error.getMessage().contains(c.getId()));
        }
    }
}
