package ca.yorku.triagedesk.detect;

import ca.yorku.triagedesk.domain.SecurityEvent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Builds synthetic events for the detector tests. */
final class TestEvents {

    static final Instant T0 = Instant.parse("2026-10-28T09:00:00Z");

    private static int counter;

    private TestEvents() {
    }

    static SecurityEvent auth(String category, String ip, String user, int secondsAfterT0) {
        return SecurityEvent.builder("t:" + (++counter), "t", T0.plusSeconds(secondsAfterT0))
                .source("auth").host("web01").user(user).srcIp(ip).category(category).build();
    }

    /** {@code count} failed logins from one IP, {@code spacingSeconds} apart, starting at {@code startSeconds}. */
    static List<SecurityEvent> failures(String ip, int count, int startSeconds, int spacingSeconds) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            events.add(auth(SecurityEvent.AUTH_FAILURE, ip, "root", startSeconds + i * spacingSeconds));
        }
        return events;
    }

    /** One failed login as root from {@code ip} at each of the given offsets (seconds after T0). */
    static List<SecurityEvent> failuresAt(String ip, int... secondsAfterT0) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int s : secondsAfterT0) {
            events.add(auth(SecurityEvent.AUTH_FAILURE, ip, "root", s));
        }
        return events;
    }

    /** An auth event that came from a Wazuh alert rather than a raw log (C11). */
    static SecurityEvent wazuhAuth(String category, String ip, int secondsAfterT0) {
        return SecurityEvent.builder("wa:" + (++counter), "alerts.json", T0.plusSeconds(secondsAfterT0))
                .source("wazuh").host("web01").user("root").srcIp(ip).category(category)
                .ruleId("5760").ruleLevel(5).build();
    }

    static SecurityEvent web(String ip, String status, int secondsAfterT0) {
        return web(ip, status, "gobuster/3.6", secondsAfterT0);
    }

    static SecurityEvent web(String ip, String status, String userAgent, int secondsAfterT0) {
        return SecurityEvent.builder("w:" + (++counter), "w", T0.plusSeconds(secondsAfterT0))
                .source("apache").host("web01").srcIp(ip).category(SecurityEvent.WEB_REQUEST)
                .attribute("status", status).attribute("userAgent", userAgent).build();
    }

    /** {@code count} web requests with the given status from one IP, {@code spacingSeconds} apart. */
    static List<SecurityEvent> webRequests(String ip, String status, int count, int startSeconds, int spacingSeconds) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            events.add(web(ip, status, startSeconds + i * spacingSeconds));
        }
        return events;
    }

    /** A Wazuh alert event. */
    static SecurityEvent alert(String ruleId, int level, String ip, String host, int secondsAfterT0) {
        return SecurityEvent.builder("al:" + (++counter), "alerts.json", T0.plusSeconds(secondsAfterT0))
                .source("wazuh").host(host).srcIp(ip).ruleId(ruleId).ruleLevel(level)
                .message("rule " + ruleId).category(SecurityEvent.ALERT).build();
    }
}
