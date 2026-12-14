package ca.yorku.triagedesk.detect;

import static ca.yorku.triagedesk.detect.TestEvents.web;
import static ca.yorku.triagedesk.detect.TestEvents.webRequests;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
import org.junit.jupiter.params.provider.ValueSource;

/** Boundaries of the default web-scan rule: 30 not-found responses to one IP within 2 minutes. */
class WebScanDetectorBoundaryTest {

    private static final String IP = "198.51.100.23";

    private final WebScanDetector detector = new WebScanDetector(30, Duration.ofMinutes(2));

    @ParameterizedTest(name = "{0} 404s {1}s apart -> {2} finding(s)")
    @CsvSource({
            "29, 1, 0",
            "30, 1, 1",
            "31, 1, 1",
            "30, 4, 1",    // spans 1m56s
            "30, 5, 0",    // spans 2m25s
    })
    void countAndSpacingAroundTheThreshold(int count, int spacing, int expected) {
        List<Finding> findings = detector.detect(webRequests(IP, "404", count, 0, spacing));

        assertEquals(expected, findings.size());
        if (expected == 1) {
            assertEquals(count, findings.get(0).events().size());
        }
    }

    @ParameterizedTest(name = "30th 404 at +{0}s -> {1} finding(s)")
    @CsvSource({"120, 1", "121, 0"})
    @DisplayName("The window is inclusive: the 30th 404 exactly 2 minutes after the 1st counts, one second later it does not")
    void windowEndIsInclusiveAndOneSecondPastIsNot(int lastOffset, int expected) {
        List<SecurityEvent> events = new ArrayList<>(webRequests(IP, "404", 29, 0, 1));
        events.add(web(IP, "404", lastOffset));

        assertEquals(expected, detector.detect(events).size());
    }

    @ParameterizedTest(name = "status {0} does not count")
    @ValueSource(strings = {"200", "301", "403", "400", "500", "4040", " 404"})
    void onlyStatus404Counts(String status) {
        List<SecurityEvent> events = new ArrayList<>(webRequests(IP, "404", 29, 0, 1));
        events.addAll(webRequests(IP, status, 30, 0, 1));

        assertEquals(0, detector.detect(events).size());
    }

    @Test
    void notFoundOnANonWebEventOrWithoutAnIpDoesNotCount() {
        List<SecurityEvent> events = new ArrayList<>(webRequests(IP, "404", 29, 0, 1));
        events.add(SecurityEvent.builder("x", "w", TestEvents.T0.plusSeconds(30)).source("apache").srcIp(IP)
                .category(SecurityEvent.OTHER).attribute("status", "404").build());
        events.addAll(webRequests(null, "404", 40, 0, 1));

        assertEquals(0, detector.detect(events).size());
    }

    @ParameterizedTest(name = "A={0}, B={1} 404s interleaved")
    @CsvSource({"30, 29, 1", "29, 29, 0", "30, 30, 2"})
    void interleavedIpsAreCountedSeparately(int countA, int countB, int expected) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < Math.max(countA, countB); i++) {
            if (i < countA) {
                events.add(web("198.51.100.23", "404", i * 2));
            }
            if (i < countB) {
                events.add(web("192.0.2.99", "404", i * 2 + 1));
            }
        }

        List<Finding> findings = detector.detect(events);

        assertEquals(expected, findings.size());
        for (Finding f : findings) {
            assertTrue(f.events().stream().allMatch(e -> e.srcIp().equals(f.srcIp())));
            assertEquals(30, f.events().size());
        }
    }

    @Test
    void outOfOrderRequestsAreSorted() {
        List<SecurityEvent> events = new ArrayList<>(webRequests(IP, "404", 30, 0, 3));
        java.util.Collections.reverse(events);

        List<Finding> findings = detector.detect(events);

        assertEquals(1, findings.size());
        assertEquals(TestEvents.T0, findings.get(0).firstSeen());
        assertTrue(findings.get(0).title().contains("30 not-found responses in 1m27s"), findings.get(0).title());
    }

    @Test
    void titleNamesTheUserAgentOnlyWhenAllRequestsShareIt() {
        List<SecurityEvent> same = webRequests(IP, "404", 30, 0, 1);
        List<SecurityEvent> mixed = new ArrayList<>(webRequests(IP, "404", 29, 0, 1));
        mixed.add(web(IP, "404", "curl/8.0", 29));

        String sameTitle = detector.detect(same).get(0).title();
        String mixedTitle = detector.detect(mixed).get(0).title();

        assertTrue(sameTitle.endsWith("(user agent gobuster/3.6)"), sameTitle);
        assertFalse(mixedTitle.contains("user agent"), mixedTitle);
    }

    @ParameterizedTest(name = "threshold {0} is rejected")
    @ValueSource(ints = {1, 0, -5})
    void thresholdBelowTwoIsRejected(int threshold) {
        assertThrows(IllegalArgumentException.class, () -> new WebScanDetector(threshold, Duration.ofMinutes(2)));
    }
}
