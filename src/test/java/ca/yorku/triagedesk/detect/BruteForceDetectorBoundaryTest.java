package ca.yorku.triagedesk.detect;

import static ca.yorku.triagedesk.detect.TestEvents.failures;
import static ca.yorku.triagedesk.detect.TestEvents.failuresAt;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.SecurityEvent;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Threshold and window boundaries of the default brute-force rule (10 failures in 5 minutes). */
class BruteForceDetectorBoundaryTest {

    private static final String IP = "203.0.113.7";

    private final BruteForceDetector detector = new BruteForceDetector(10, Duration.ofMinutes(5));

    @ParameterizedTest(name = "{0} failures {1}s apart -> {2} finding(s)")
    @CsvSource({
            "9,  1,  0",   // one below the threshold
            "10, 1,  1",   // exactly at the threshold
            "11, 1,  1",
            "10, 33, 1",   // spans 4m57s
            "10, 34, 0",   // spans 5m06s: no 5-minute window holds 10
            "50, 30, 1",   // a long steady attack is one burst, not many
    })
    void countAndSpacingAroundTheThreshold(int count, int spacingSeconds, int expected) {
        List<Finding> findings = detector.detect(failures(IP, count, 0, spacingSeconds));

        assertEquals(expected, findings.size());
        if (expected == 1) {
            assertEquals(count, findings.get(0).events().size(), "every failure in the burst is evidence");
        }
    }

    @ParameterizedTest(name = "10th failure at +{0}s -> {1} finding(s)")
    @CsvSource({"299, 1", "300, 1", "301, 0"})
    @DisplayName("The window is inclusive: the 10th failure exactly 5 minutes after the 1st still counts, one second later it does not")
    void windowEndIsInclusiveAndOneSecondPastIsNot(int lastOffset, int expected) {
        List<SecurityEvent> events = failuresAt(IP, 0, 1, 2, 3, 4, 5, 6, 7, 8, lastOffset);

        assertEquals(expected, detector.detect(events).size());
    }

    @ParameterizedTest(name = "gap of {0}s between two bursts -> {1} finding(s)")
    @CsvSource({"300, 1", "301, 2"})
    @DisplayName("Bursts exactly one window apart are merged; one second more splits them")
    void burstsExactlyOneWindowApartAreMerged(int gapSeconds, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 10, 0, 1));
        events.addAll(failures(IP, 10, 9 + gapSeconds, 1));

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        assertEquals(20, findings.stream().mapToInt(f -> f.events().size()).sum());
    }

    @ParameterizedTest(name = "A={0}, B={1}, C={2} failures interleaved")
    @CsvSource({"10, 9, 10", "9, 9, 9", "10, 10, 10", "20, 0, 9"})
    @DisplayName("Interleaved IPs are counted separately")
    void interleavedIpsAreCountedSeparately(int countA, int countB, int countC) {
        String[] ips = {"203.0.113.7", "198.51.100.44", "192.0.2.10"};
        int[] counts = {countA, countB, countC};
        List<SecurityEvent> events = new ArrayList<>();
        int second = 0;
        for (int round = 0; round < 20; round++) {
            for (int k = 0; k < ips.length; k++) {
                if (round < counts[k]) {
                    events.add(TestEvents.auth(SecurityEvent.AUTH_FAILURE, ips[k], "root", second++));
                }
            }
        }

        List<Finding> findings = detector.detect(events);

        List<String> expectedIps = new ArrayList<>();
        for (int k = 0; k < ips.length; k++) {
            if (counts[k] >= 10) {
                expectedIps.add(ips[k]);
            }
        }
        assertEquals(expectedIps, findings.stream().map(Finding::srcIp).toList());
        for (Finding f : findings) {
            assertTrue(f.events().stream().allMatch(e -> e.srcIp().equals(f.srcIp())), "no evidence from another IP");
        }
    }

    @Test
    @DisplayName("Events out of time order are sorted before counting")
    void eventsOutOfTimeOrderAreSorted() {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 10, 0, 30));
        Collections.shuffle(events, new Random(42));

        List<Finding> findings = detector.detect(events);

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals(TestEvents.T0, f.firstSeen());
        assertEquals(TestEvents.T0.plusSeconds(270), f.lastSeen());
        List<SecurityEvent> evidence = f.events();
        for (int i = 1; i < evidence.size(); i++) {
            assertTrue(!evidence.get(i).timestamp().isBefore(evidence.get(i - 1).timestamp()), "evidence oldest first");
        }
        assertTrue(f.title().contains("10 failed logins in 4m30s against 1 account"), f.title());
    }

    @ParameterizedTest(name = "{0} raw failures + {1} Wazuh failures -> {2} finding(s)")
    @CsvSource({"9, 1, 0", "9, 20, 0", "0, 15, 0", "10, 5, 1"})
    @DisplayName("C11: Wazuh alert events never count towards a brute force")
    void wazuhAuthEventsDoNotCountTowardsTheThreshold(int raw, int wazuh, int expected) {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, raw, 0, 5));
        for (int i = 0; i < wazuh; i++) {
            events.add(TestEvents.wazuhAuth(SecurityEvent.AUTH_FAILURE, IP, i * 5 + 2));
        }

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        if (expected == 1) {
            assertEquals(raw, findings.get(0).events().size());
            assertTrue(findings.get(0).events().stream().noneMatch(e -> "wazuh".equals(e.source())));
        }
    }

    @ParameterizedTest(name = "{0} distinct account(s)")
    @CsvSource({"1, '1 account'", "2, '2 accounts'", "5, '5 accounts'"})
    void titleAndUserReflectTheTargetedAccounts(int accounts, String expectedText) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            events.add(TestEvents.auth(SecurityEvent.AUTH_FAILURE, IP, "user" + (i % accounts), i));
        }

        Finding f = detector.detect(events).get(0);

        assertTrue(f.title().endsWith("against " + expectedText), f.title());
        if (accounts == 1) {
            assertEquals("user0", f.user());
        } else {
            assertNull(f.user(), "no single account when several were targeted");
        }
    }

    @ParameterizedTest(name = "threshold {0}, window {1}s: {2} failures {3}s apart -> {4}")
    @CsvSource({
            "3,  60, 3, 30, 1",   // 3 in exactly 60s
            "3,  60, 3, 31, 0",   // 3 in 62s
            "2,  10, 2, 10, 1",   // smallest allowed threshold
            "2,  10, 2, 11, 0",
            "20, 300, 19, 1, 0",
            "20, 300, 20, 1, 1",
    })
    void thresholdAndWindowComeFromTheConstructor(int threshold, int windowSeconds, int count, int spacing, int expected) {
        BruteForceDetector custom = new BruteForceDetector(threshold, Duration.ofSeconds(windowSeconds));

        assertEquals(expected, custom.detect(failures(IP, count, 0, spacing)).size());
    }

    @ParameterizedTest(name = "threshold {0} is rejected")
    @ValueSource(ints = {1, 0, -1, Integer.MIN_VALUE})
    void thresholdBelowTwoIsRejected(int threshold) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new BruteForceDetector(threshold, Duration.ofMinutes(5)));
        assertTrue(e.getMessage().contains("at least 2"), e.getMessage());
        assertDoesNotThrow(() -> new BruteForceDetector(2, Duration.ofMinutes(5)));
    }

    @Test
    void successesAndOtherCategoriesAreNotFailures() {
        List<SecurityEvent> events = new ArrayList<>(failures(IP, 9, 0, 1));
        events.add(TestEvents.auth(SecurityEvent.AUTH_SUCCESS, IP, "root", 10));
        events.add(TestEvents.auth(SecurityEvent.PRIVILEGE, IP, "root", 11));

        assertEquals(List.of(), detector.detect(events));
        assertEquals(List.of(), detector.detect(List.of()));
    }
}
