package ca.yorku.triagedesk.detect;

import static ca.yorku.triagedesk.detect.TestEvents.auth;
import static ca.yorku.triagedesk.detect.TestEvents.failures;
import static ca.yorku.triagedesk.detect.TestEvents.failuresAt;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Boundaries of the default rule: a success after 5 or more failures from the same IP in the previous 10 minutes. */
class SuccessAfterFailureDetectorBoundaryTest {

    private static final String IP = "203.0.113.7";
    private static final int SUCCESS_AT = 1000;

    private final SuccessAfterFailureDetector detector = new SuccessAfterFailureDetector(5, Duration.ofMinutes(10));

    @ParameterizedTest(name = "{0} failures before the success -> {1} finding(s)")
    @CsvSource({"0, 0", "4, 0", "5, 1", "6, 1", "13, 1"})
    void failureCountAroundTheMinimum(int failureCount, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, failureCount, SUCCESS_AT - 200, 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "deploy", SUCCESS_AT));

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        if (expected == 1) {
            assertEquals(failureCount + 1, findings.get(0).events().size(), "all failures plus the success");
            assertTrue(findings.get(0).title().endsWith("after " + failureCount + " failed attempts"),
                    findings.get(0).title());
        }
    }

    @ParameterizedTest(name = "oldest failure {0}s before the success -> {1} finding(s)")
    @CsvSource({"599, 1", "600, 1", "601, 0"})
    @DisplayName("The window start is inclusive: a failure exactly 10 minutes before the success counts, 10m01s does not")
    void failureExactlyAtWindowStartCountsAndOneSecondEarlierDoesNot(int oldestSecondsBefore, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failuresAt(IP,
                SUCCESS_AT - oldestSecondsBefore, SUCCESS_AT - 40, SUCCESS_AT - 30, SUCCESS_AT - 20, SUCCESS_AT - 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "deploy", SUCCESS_AT));

        assertEquals(expected, detector.detect(events).size());
    }

    @ParameterizedTest(name = "{0} failures before and {1} after the success -> {2}")
    @CsvSource({"0, 5, 0", "4, 5, 0", "5, 5, 1"})
    void failuresAfterTheSuccessDoNotCount(int before, int after, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, before, SUCCESS_AT - 100, 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "deploy", SUCCESS_AT));
        events.addAll(failures(IP, after, SUCCESS_AT + 1, 10));

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        if (expected == 1) {
            assertEquals(before + 1, findings.get(0).events().size());
        }
    }

    @ParameterizedTest(name = "success from {0} as {1} -> {2} finding(s)")
    @CsvSource(value = {
            "203.0.113.7,   root,   1",   // same IP, same account
            "203.0.113.7,   deploy, 1",   // same IP, different account: still a guessed password from that IP
            "198.51.100.44, root,   0",   // same account, different IP
            "NULL,          root,   0",   // no source IP: cannot be linked
    }, nullValues = "NULL")
    @DisplayName("Failures are linked to a success by source IP, not by account")
    void successIsMatchedBySourceIpNotByAccount(String successIp, String successUser, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 5, SUCCESS_AT - 100, 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, successIp, successUser, SUCCESS_AT));

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        if (expected == 1) {
            Finding f = findings.get(0);
            assertEquals(successUser, f.user(), "the finding names the account that logged in");
            assertEquals(IP, f.srcIp());
            assertEquals("web01", f.host());
        }
    }

    @Test
    void successWithoutAUserIsReportedAsUnknownAccount() {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 5, 0, 10));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, null, 60));

        Finding f = detector.detect(events).get(0);

        assertTrue(f.title().startsWith("Successful login as unknown account from " + IP), f.title());
    }

    @Test
    @DisplayName("Events out of time order: evidence is the failures oldest first, then the success")
    void eventsOutOfTimeOrderAreHandled() {
        List<SecurityEvent> events = new ArrayList<>();
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "deploy", SUCCESS_AT));
        events.addAll(failuresAt(IP, SUCCESS_AT - 10, SUCCESS_AT - 500, SUCCESS_AT - 30, SUCCESS_AT - 200, SUCCESS_AT - 1));

        List<Finding> findings = detector.detect(events);

        assertEquals(1, findings.size());
        List<SecurityEvent> evidence = findings.get(0).events();
        assertEquals(List.of(SUCCESS_AT - 500, SUCCESS_AT - 200, SUCCESS_AT - 30, SUCCESS_AT - 10, SUCCESS_AT - 1, SUCCESS_AT),
                evidence.stream().map(e -> (int) Duration.between(TestEvents.T0, e.timestamp()).getSeconds()).toList());
        assertEquals(SecurityEvent.AUTH_SUCCESS, evidence.get(evidence.size() - 1).category());
    }

    @ParameterizedTest(name = "Wazuh failures={0}, Wazuh success={1}")
    @CsvSource({"true, false", "false, true", "true, true"})
    @DisplayName("C11: Wazuh alert events are ignored on both sides of the pattern")
    void wazuhAuthEventsAreIgnored(boolean wazuhFailures, boolean wazuhSuccess) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            int at = SUCCESS_AT - 100 + i * 10;
            events.add(wazuhFailures
                    ? TestEvents.wazuhAuth(SecurityEvent.AUTH_FAILURE, IP, at)
                    : auth(SecurityEvent.AUTH_FAILURE, IP, "root", at));
        }
        events.add(wazuhSuccess
                ? TestEvents.wazuhAuth(SecurityEvent.AUTH_SUCCESS, IP, SUCCESS_AT)
                : auth(SecurityEvent.AUTH_SUCCESS, IP, "root", SUCCESS_AT));

        assertEquals(0, detector.detect(events).size());
    }

    @ParameterizedTest(name = "min {0} failures in {1}s: {2} failures, oldest {3}s before -> {4}")
    @CsvSource({
            "2, 60, 2, 60, 1",
            "2, 60, 2, 61, 0",
            "1, 60, 1, 30, 1",
            "8, 600, 7, 100, 0",
            "8, 600, 8, 100, 1",
    })
    void minimumAndWindowComeFromTheConstructor(int minFailures, int windowSeconds, int count, int oldest, int expected) {
        SuccessAfterFailureDetector custom = new SuccessAfterFailureDetector(minFailures, Duration.ofSeconds(windowSeconds));
        List<SecurityEvent> events = new ArrayList<>();
        events.add(auth(SecurityEvent.AUTH_FAILURE, IP, "root", SUCCESS_AT - oldest));
        events.addAll(failures(IP, count - 1, SUCCESS_AT - count + 1, 1));
        events.add(auth(SecurityEvent.AUTH_SUCCESS, IP, "root", SUCCESS_AT));

        assertEquals(expected, custom.detect(events).size());
    }
}
