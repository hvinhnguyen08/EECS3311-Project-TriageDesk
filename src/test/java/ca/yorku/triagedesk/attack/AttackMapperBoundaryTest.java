package ca.yorku.triagedesk.attack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.AttackTechnique;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import ca.yorku.triagedesk.util.Json;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The bundled catalogue and the hybrid mapping rules of C22: only catalogue IDs are kept, each with its source. */
class AttackMapperBoundaryTest {

    private static final AttackMapper MAPPER = AttackMapper.loadBundled();
    private static final Pattern TECHNIQUE_ID = Pattern.compile("T\\d{4}(\\.\\d{3})?");

    @SafeVarargs
    private static Case caseWith(List<String>... techniqueIdsPerFinding) {
        List<Finding> findings = new java.util.ArrayList<>();
        int n = 0;
        for (List<String> ids : techniqueIdsPerFinding) {
            SecurityEvent e = SecurityEvent.builder("e" + n, "b", Instant.parse("2026-10-28T09:00:00Z").plusSeconds(n)).build();
            findings.add(new Finding("d" + n++, "t", Severity.HIGH, "203.0.113.7", "web01", null, ids, null, null, List.of(e)));
        }
        return new Case("CASE-0001", "t", findings);
    }

    @Test
    @DisplayName("The bundled catalogue loads all 96 techniques, each with a well-formed unique ID, a name and tactics")
    void catalogueLoadsEveryTechnique() throws IOException {
        JsonNode techniques;
        try (InputStream in = AttackMapper.class.getResourceAsStream(AttackMapper.CATALOGUE_RESOURCE)) {
            techniques = Json.mapper().readTree(in).path("techniques");
        }
        assertEquals(96, techniques.size(), "C22: a hand-curated subset of 96 techniques");
        assertEquals(96, MAPPER.size(), "every technique in the file is loaded, none overwritten by a duplicate ID");

        Set<String> ids = new HashSet<>();
        for (JsonNode t : techniques) {
            String id = t.path("id").asText();
            assertTrue(TECHNIQUE_ID.matcher(id).matches(), id);
            assertTrue(ids.add(id), "duplicate " + id);
            AttackTechnique loaded = MAPPER.find(id);
            assertNotNull(loaded, id);
            assertFalse(loaded.name().isBlank(), id);
            assertFalse(loaded.tactic().isBlank(), id + " has no tactic");
        }
    }

    @Test
    @DisplayName("Techniques with several tactics keep all of them, comma-separated (C22)")
    void multipleTacticsAreKept() {
        AttackTechnique validAccounts = MAPPER.find("T1078");
        assertNotNull(validAccounts, "T1078 Valid Accounts is in the subset");
        assertTrue(validAccounts.tactic().contains(", "), validAccounts.tactic());
        assertTrue(validAccounts.tactic().contains("Initial Access"), validAccounts.tactic());
    }

    @ParameterizedTest(name = "find(\"{0}\") resolves")
    @ValueSource(strings = {"T1110.001", "t1110.001", "  T1110.001  ", "T1110"})
    @DisplayName("Lookup ignores case and surrounding blanks; a parent technique and its sub-technique are distinct")
    void findNormalisesTheId(String id) {
        AttackTechnique t = MAPPER.find(id);

        assertNotNull(t);
        assertEquals(id.strip().toUpperCase(), t.id());
    }

    @ParameterizedTest(name = "\"{0}\" is not a catalogue technique")
    @ValueSource(strings = {"T9999", "T1110.999", "T1110.01", "T11100", "TA0006", "1110", "T1110 001", "", "   ",
        "Brute Force", "T1110.001; DROP TABLE"})
    @DisplayName("Unknown, invented and malformed IDs are not found")
    void unknownIdsAreNotFound(String id) {
        assertNull(MAPPER.find(id));
    }

    @Test
    @DisplayName("find(null) is null rather than an exception")
    void findNull() {
        assertNull(MAPPER.find(null));
    }

    @Test
    @DisplayName("Invented IDs suggested by the AI are rejected (normalised) and never stored on the case")
    void inventedAgentIdsAreRejected() {
        MappingResult r = MAPPER.map(caseWith(List.of()), false,
                c -> List.of("T9999", " t1110.001 ", "T1059.999", "Credential Access"));

        assertEquals(List.of("T1110.001"), r.techniques().stream().map(AttackTechnique::id).toList());
        assertEquals(List.of("T9999", "T1059.999", "CREDENTIAL ACCESS"), r.rejected());
        assertEquals(List.of("T1110.001"), r.fromAgent());
        assertEquals(List.of(), r.fromDetections());
    }

    @Test
    @DisplayName("Unknown detection IDs are rejected, and if none is left the agent is asked")
    void unknownDetectionIdsAreRejected() {
        AtomicInteger asked = new AtomicInteger();

        MappingResult r = MAPPER.map(caseWith(List.of("T0000", "T1110.999")), false, c -> {
            asked.incrementAndGet();
            return List.of("T1110");
        });

        assertEquals(1, asked.get());
        assertEquals(List.of("T0000", "T1110.999"), r.rejected());
        assertEquals(List.of("T1110"), r.fromAgent());
    }

    @Test
    @DisplayName("Source labels: detection IDs are \"detection\", AI-only IDs are \"AI\", others are blank")
    void sourceLabels() {
        MappingResult r = MAPPER.map(caseWith(List.of("T1110.001")), true, c -> List.of("T1110.001", "T1078"));

        assertEquals("detection", r.sourceOf("T1110.001"), "an ID both sides found counts as a detection");
        assertEquals("AI", r.sourceOf("T1078"));
        assertEquals("", r.sourceOf("T1059"));
        assertEquals(List.of("T1110.001", "T1078"), r.techniques().stream().map(AttackTechnique::id).toList(),
                "detections first, then the agent's additions");
    }

    @Test
    @DisplayName("Duplicates across findings, in different case and from the agent are stored once")
    void duplicatesAreRemoved() {
        MappingResult r = MAPPER.map(caseWith(List.of("T1110.001", "t1110.001"), List.of(" T1110.001", "T1078")), true,
                c -> List.of("t1078", "T1548.003", "T1548.003 ", "T1110.001"));

        assertEquals(List.of("T1110.001", "T1078", "T1548.003"), r.techniques().stream().map(AttackTechnique::id).toList());
        assertEquals(List.of("T1110.001", "T1078"), r.fromDetections());
        assertEquals(List.of("T1548.003"), r.fromAgent());
        assertEquals(List.of(), r.rejected());
    }

    @Test
    @DisplayName("An AI that suggests nothing leaves the detections; with no detections it means an empty mapping")
    void emptySuggestions() {
        MappingResult withDetections = MAPPER.map(caseWith(List.of("T1110")), true, c -> List.of());
        assertEquals(List.of("T1110"), withDetections.fromDetections());

        MappingResult nothing = MAPPER.map(caseWith(List.of()), false, c -> List.of());
        assertEquals(List.of(), nothing.techniques());
    }

    @Test
    @DisplayName("If the AI fails while detections already mapped techniques, its own error reaches the caller")
    void agentFailureWithDetections() {
        RuntimeException boom = new RuntimeException("AI service unavailable");

        RuntimeException thrown = assertThrows(RuntimeException.class,
                () -> MAPPER.map(caseWith(List.of("T1110")), true, c -> { throw boom; }));

        assertSame(boom, thrown);
    }

    @Test
    @DisplayName("A custom catalogue is used as given: IDs outside it are rejected even if they are real ATT&CK IDs")
    void customCatalogue() {
        AttackMapper small = new AttackMapper(java.util.Map.of("T1110", new AttackTechnique("T1110", "Brute Force", "Credential Access")));

        MappingResult r = small.map(caseWith(List.of("T1110", "T1078")), false, c -> List.of());

        assertEquals(1, small.size());
        assertEquals(List.of("T1110"), r.fromDetections());
        assertEquals(List.of("T1078"), r.rejected());
    }
}
