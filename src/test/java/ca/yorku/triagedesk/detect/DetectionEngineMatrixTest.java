package ca.yorku.triagedesk.detect;

import static ca.yorku.triagedesk.detect.TestEvents.auth;
import static ca.yorku.triagedesk.detect.TestEvents.failures;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import ca.yorku.triagedesk.testutil.SampleData;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Engine behaviour: failing detectors, empty input, combining and ordering, configured thresholds. */
class DetectionEngineMatrixTest {

    private static final String IP = "203.0.113.7";

    /** A detector that returns one finding at the given offset, counting its calls. */
    private static final class FixedDetector implements Detector {
        private final String name;
        private final int secondsAfterT0;
        final AtomicInteger calls = new AtomicInteger();

        FixedDetector(String name, int secondsAfterT0) {
            this.name = name;
            this.secondsAfterT0 = secondsAfterT0;
        }

        @Override
        public List<Finding> detect(List<SecurityEvent> events) {
            calls.incrementAndGet();
            SecurityEvent e = auth(SecurityEvent.AUTH_FAILURE, IP, "root", secondsAfterT0);
            return List.of(new Finding(name, name + " finding", Severity.LOW, IP, null, null, null, null, null,
                    List.of(e)));
        }

        @Override
        public String name() {
            return name;
        }
    }

    private static Detector failing(String name, Supplier<RuntimeException> error) {
        return new Detector() {
            @Override
            public List<Finding> detect(List<SecurityEvent> events) {
                throw error.get();
            }

            @Override
            public String name() {
                return name;
            }
        };
    }

    private static List<SecurityEvent> someEvents() {
        return List.of(auth(SecurityEvent.AUTH_SUCCESS, IP, "root", 0));
    }

    @ParameterizedTest(name = "failing detector registered at position {0}")
    @ValueSource(ints = {0, 1, 2})
    @DisplayName("A detector that throws is skipped and reported; the others still run")
    void failingDetectorAtAnyPositionIsSkipped(int position) {
        List<Detector> detectors = new ArrayList<>(List.of(new FixedDetector("a", 10), new FixedDetector("b", 20)));
        detectors.add(position, failing("broken", () -> new IllegalStateException("boom")));
        DetectionEngine engine = new DetectionEngine();
        detectors.forEach(engine::register);

        List<Finding> findings = engine.runAll(someEvents());

        assertEquals(List.of("a", "b"), findings.stream().map(Finding::detector).toList());
        assertEquals(List.of("broken failed: boom"), engine.getLastErrors());
    }

    static Stream<Arguments> exceptions() {
        return Stream.of(
                Arguments.of((Supplier<RuntimeException>) () -> new IllegalArgumentException("bad input"),
                        "x failed: bad input"),
                Arguments.of((Supplier<RuntimeException>) NullPointerException::new,
                        "x failed: NullPointerException"),
                Arguments.of((Supplier<RuntimeException>) () -> new UnsupportedOperationException(),
                        "x failed: UnsupportedOperationException"));
    }

    @ParameterizedTest(name = "{1}")
    @MethodSource("exceptions")
    @DisplayName("The error names the detector and says what went wrong, even without an exception message")
    void errorMessageIsAlwaysInformative(Supplier<RuntimeException> error, String expected) {
        DetectionEngine engine = new DetectionEngine();
        engine.register(failing("x", error));

        assertEquals(List.of(), engine.runAll(someEvents()));
        assertEquals(List.of(expected), engine.getLastErrors());
    }

    @Test
    void detectorReturningNullIsReportedNotFatal() {
        DetectionEngine engine = new DetectionEngine();
        engine.register(new Detector() {
            @Override
            public List<Finding> detect(List<SecurityEvent> events) {
                return null;
            }

            @Override
            public String name() {
                return "nully";
            }
        });
        engine.register(new FixedDetector("ok", 0));

        List<Finding> findings = engine.runAll(someEvents());

        assertEquals(1, findings.size());
        assertEquals(1, engine.getLastErrors().size());
        assertTrue(engine.getLastErrors().get(0).startsWith("nully failed: "), engine.getLastErrors().get(0));
    }

    @Test
    void errorsAreInRegistrationOrderAndClearedByTheNextRun() {
        DetectionEngine engine = new DetectionEngine();
        engine.register(failing("first", () -> new IllegalStateException("one")));
        engine.register(failing("second", () -> new IllegalStateException("two")));

        engine.runAll(someEvents());
        assertEquals(List.of("first failed: one", "second failed: two"), engine.getLastErrors());

        engine.runAll(List.of());
        assertEquals(List.of(), engine.getLastErrors(), "a new run starts with no errors");
    }

    @ParameterizedTest(name = "[{index}] no events")
    @MethodSource("noEvents")
    @DisplayName("No events: no findings, no errors, and no detector is called")
    void noEventsGiveNoFindingsWithoutCallingDetectors(List<SecurityEvent> events) {
        FixedDetector fixed = new FixedDetector("fixed", 0);
        DetectionEngine engine = new DetectionEngine();
        engine.register(fixed);
        engine.register(failing("broken", () -> new IllegalStateException("boom")));

        assertEquals(List.of(), engine.runAll(events));
        assertEquals(List.of(), engine.getLastErrors());
        assertEquals(0, fixed.calls.get());
    }

    static Stream<Arguments> noEvents() {
        return Stream.of(Arguments.of((List<SecurityEvent>) null), Arguments.of(List.of()));
    }

    @Test
    @DisplayName("Benign events give no findings (\"no suspicious activity\") and no errors")
    void benignEventsGiveNoFindings() {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 3, 0, 60));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "root", 200));
        events.add(TestEvents.web(IP, "200", 10));
        events.add(TestEvents.alert("5715", 3, "192.168.1.20", "web01", 30));
        DetectionEngine engine = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of()));

        assertEquals(List.of(), engine.runAll(events));
        assertEquals(List.of(), engine.getLastErrors());
    }

    @Test
    @DisplayName("Findings of all detectors are combined, ordered by first-seen time and then detector name")
    void findingsFromSeveralDetectorsAreCombinedAndOrdered() {
        DetectionEngine engine = new DetectionEngine();
        engine.register(new FixedDetector("zeta", 30));
        engine.register(new FixedDetector("beta", 10));
        engine.register(new FixedDetector("alpha", 30));
        engine.register(new FixedDetector("gamma", 0));

        List<Finding> findings = engine.runAll(someEvents());

        assertEquals(List.of("gamma", "beta", "alpha", "zeta"), findings.stream().map(Finding::detector).toList());
    }

    @Test
    void realDetectorsCombineOnOneAttack() {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 10, 0, 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "deploy", 120));
        events.addAll(TestEvents.webRequests(IP, "404", 30, 200, 1));
        events.add(TestEvents.alert("5763", 10, IP, "web01", 95));

        List<Finding> findings = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of())).runAll(events);

        // brute force and success-after-failure both start with the failure at T0: the name breaks the tie
        assertEquals(List.of(BruteForceDetector.NAME, SuccessAfterFailureDetector.NAME, WazuhAlertDetector.NAME,
                WebScanDetector.NAME), findings.stream().map(Finding::detector).toList());
    }

    static Stream<Arguments> sampleFiles() {
        return Stream.of(
                Arguments.of("alerts.json", (Supplier<List<SecurityEvent>>) SampleData::alerts, 5, 0, 0, 0),
                Arguments.of("auth.log", (Supplier<List<SecurityEvent>>) SampleData::authLog, 0, 1, 1, 0),
                Arguments.of("access.log", (Supplier<List<SecurityEvent>>) SampleData::accessLog, 0, 0, 0, 1),
                Arguments.of("all three", (Supplier<List<SecurityEvent>>) SampleData::all, 5, 1, 1, 1));
    }

    @ParameterizedTest(name = "{0}: {2} Wazuh, {3} brute force, {4} success-after-failure, {5} web scan")
    @MethodSource("sampleFiles")
    @DisplayName("Sample files give the documented findings (8 in total, README)")
    void sampleFilesGiveTheDocumentedFindings(String name, Supplier<List<SecurityEvent>> events,
                                              int wazuh, int bruteForce, int successAfterFailure, int webScan) {
        DetectionEngine engine = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of()));

        List<Finding> findings = engine.runAll(events.get());

        assertEquals(wazuh + bruteForce + successAfterFailure + webScan, findings.size());
        assertEquals(wazuh, count(findings, WazuhAlertDetector.NAME));
        assertEquals(bruteForce, count(findings, BruteForceDetector.NAME));
        assertEquals(successAfterFailure, count(findings, SuccessAfterFailureDetector.NAME));
        assertEquals(webScan, count(findings, WebScanDetector.NAME));
        assertEquals(List.of(), engine.getLastErrors());
        assertEquals(findings, engine.runAll(events.get()), "running again gives the same findings");
    }

    private static long count(List<Finding> findings, String detector) {
        return findings.stream().filter(f -> f.detector().equals(detector)).count();
    }

    @Test
    void standardEngineRegistersTheFourDetectorsInOrder() {
        DetectionEngine engine = DetectionEngine.withStandardDetectors(AppConfig.load(null, Map.of()));

        assertEquals(List.of(WazuhAlertDetector.NAME, BruteForceDetector.NAME, SuccessAfterFailureDetector.NAME,
                WebScanDetector.NAME), engine.getDetectors().stream().map(Detector::name).toList());
        assertThrows(NullPointerException.class, () -> engine.register(null));
    }

    static Stream<Arguments> configuredThresholds() {
        // settings, events, detector, expected findings
        return Stream.of(
                Arguments.of(Map.of("DETECT_WAZUH_MIN_LEVEL", "10"),
                        List.of(TestEvents.alert("100", 9, IP, "web01", 0)), WazuhAlertDetector.NAME, 0),
                Arguments.of(Map.of("DETECT_WAZUH_MIN_LEVEL", "10"),
                        List.of(TestEvents.alert("100", 10, IP, "web01", 0)), WazuhAlertDetector.NAME, 1),
                Arguments.of(Map.of(), List.of(TestEvents.alert("100", 6, IP, "web01", 0)), WazuhAlertDetector.NAME, 0),
                Arguments.of(Map.of("DETECT_BRUTE_FORCE_THRESHOLD", "3", "DETECT_BRUTE_FORCE_WINDOW_MINUTES", "1"),
                        failures(IP, 3, 0, 30), BruteForceDetector.NAME, 1),
                Arguments.of(Map.of("DETECT_BRUTE_FORCE_THRESHOLD", "3", "DETECT_BRUTE_FORCE_WINDOW_MINUTES", "1"),
                        failures(IP, 3, 0, 31), BruteForceDetector.NAME, 0),
                Arguments.of(Map.of(), failures(IP, 9, 0, 1), BruteForceDetector.NAME, 0),
                Arguments.of(Map.of("DETECT_SUCCESS_AFTER_FAILURE_MIN_FAILURES", "2",
                                "DETECT_SUCCESS_AFTER_FAILURE_WINDOW_MINUTES", "1"),
                        withSuccess(failures(IP, 2, 0, 30), 60), SuccessAfterFailureDetector.NAME, 1),
                Arguments.of(Map.of("DETECT_SUCCESS_AFTER_FAILURE_MIN_FAILURES", "2",
                                "DETECT_SUCCESS_AFTER_FAILURE_WINDOW_MINUTES", "1"),
                        withSuccess(failures(IP, 2, 0, 30), 61), SuccessAfterFailureDetector.NAME, 0),
                Arguments.of(Map.of("DETECT_WEB_SCAN_THRESHOLD", "5", "DETECT_WEB_SCAN_WINDOW_MINUTES", "1"),
                        TestEvents.webRequests(IP, "404", 5, 0, 15), WebScanDetector.NAME, 1),
                Arguments.of(Map.of("DETECT_WEB_SCAN_THRESHOLD", "5", "DETECT_WEB_SCAN_WINDOW_MINUTES", "1"),
                        TestEvents.webRequests(IP, "404", 5, 0, 16), WebScanDetector.NAME, 0),
                // invalid values fall back to the defaults (10 failures in 5 minutes)
                Arguments.of(Map.of("DETECT_BRUTE_FORCE_THRESHOLD", "0"), failures(IP, 9, 0, 1), BruteForceDetector.NAME, 0),
                Arguments.of(Map.of("DETECT_BRUTE_FORCE_THRESHOLD", "abc"), failures(IP, 10, 0, 1), BruteForceDetector.NAME, 1));
    }

    private static List<SecurityEvent> withSuccess(List<SecurityEvent> failures, int successAt) {
        List<SecurityEvent> events = new ArrayList<>(failures);
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "root", successAt));
        return events;
    }

    @ParameterizedTest(name = "[{index}] {0} -> {3} {2} finding(s)")
    @MethodSource("configuredThresholds")
    @DisplayName("Thresholds and windows are taken from the configuration (DETECT_*)")
    void thresholdsAndWindowsComeFromTheConfiguration(Map<String, String> settings, List<SecurityEvent> events,
                                                      String detector, int expected) {
        DetectionEngine engine = DetectionEngine.withStandardDetectors(AppConfig.load(null, settings));

        assertEquals(expected, count(engine.runAll(events), detector));
    }

    @ParameterizedTest(name = "{0}=1")
    @CsvSource({"DETECT_BRUTE_FORCE_THRESHOLD", "DETECT_WEB_SCAN_THRESHOLD"})
    @DisplayName("A threshold of 1 is rejected with a message naming the setting")
    void thresholdOfOneNamesTheSetting(String key) {
        AppConfig config = AppConfig.load(null, Map.of(key, "1"));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> DetectionEngine.withStandardDetectors(config));
        assertTrue(e.getMessage().contains(key), e.getMessage());
        assertTrue(e.getMessage().contains("at least 2"), e.getMessage());
    }

    @Test
    void windowsAreReallyMinutes() {
        AppConfig config = AppConfig.load(null, Map.of("DETECT_BRUTE_FORCE_WINDOW_MINUTES", "2"));
        DetectionEngine engine = DetectionEngine.withStandardDetectors(config);

        assertEquals(Duration.ofMinutes(2), config.getBruteForceWindow());
        assertEquals(1, count(engine.runAll(failures(IP, 10, 0, 13)), BruteForceDetector.NAME));   // 1m57s
        assertEquals(0, count(engine.runAll(failures(IP, 10, 0, 14)), BruteForceDetector.NAME));   // 2m06s
    }
}
