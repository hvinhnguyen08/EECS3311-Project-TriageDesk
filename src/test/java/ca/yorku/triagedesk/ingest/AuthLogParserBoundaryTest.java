package ca.yorku.triagedesk.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.SecurityEvent;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Boundary and invalid-input cases for the auth.log parser, including the C8 year rollover. */
class AuthLogParserBoundaryTest {

    private static final String FAILED = "Oct 28 09:14:02 web01 sshd[2231]: Failed password for root from 203.0.113.7 port 51022 ssh2";

    private final AuthLogParser parser = parserAt("2026-11-01T00:00:00Z", ZoneOffset.UTC);

    @TempDir
    Path dir;

    private static AuthLogParser parserAt(String now, ZoneId zone) {
        return new AuthLogParser(Clock.fixed(Instant.parse(now), ZoneOffset.UTC), zone);
    }

    private List<SecurityEvent> parseFile(byte[] bytes) throws IOException {
        Path file = dir.resolve("auth.log");
        Files.write(file, bytes);
        return parser.parse(LogParserFactory.readLines(file), "auth.log");
    }

    private SecurityEvent parseOne(String line) {
        List<SecurityEvent> events = parser.parse(List.of(line), "auth.log");
        assertEquals(1, events.size(), "expected one event for: " + line);
        return events.get(0);
    }

    @Test
    @DisplayName("No lines, or only blank lines, give no events")
    void emptyOrBlankInputGivesNoEvents() {
        assertTrue(parser.parse(List.of(), "auth.log").isEmpty());
        assertTrue(parser.parse(List.of("", "  "), "auth.log").isEmpty());
    }

    @Test
    @DisplayName("A UTF-8 byte-order mark and CRLF line endings do not lose or corrupt lines")
    void byteOrderMarkAndCrlfAreTolerated() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF});
        out.writeBytes((FAILED + "\r\n" + FAILED + "\r\n").getBytes(StandardCharsets.UTF_8));

        List<SecurityEvent> events = parseFile(out.toByteArray());

        assertEquals(2, events.size());
        assertEquals("auth.log:1", events.get(0).id());
        assertEquals("51022", events.get(1).attribute("port"), "no trailing \\r left on the last field");
    }

    @Test
    @DisplayName("A 200 000-character syslog line is parsed")
    void veryLongLineIsParsed() {
        String longMessage = "Received disconnect: " + "A".repeat(200_000);
        SecurityEvent e = parseOne("Oct 28 09:14:02 web01 sshd[1]: " + longMessage);
        assertEquals(longMessage, e.message());
        assertEquals(SecurityEvent.OTHER, e.category());
    }

    @Test
    @DisplayName("Invalid UTF-8 bytes in a user name are replaced and the line is still a failed login")
    void invalidUtf8BytesAreReplacedNotFatal() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("Oct 28 09:14:02 web01 sshd[2]: Failed password for invalid user ad".getBytes(StandardCharsets.UTF_8));
        out.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xFE});
        out.writeBytes(" from 203.0.113.7 port 22 ssh2\n".getBytes(StandardCharsets.UTF_8));

        SecurityEvent e = parseFile(out.toByteArray()).get(0);

        assertEquals(SecurityEvent.AUTH_FAILURE, e.category());
        assertEquals("ad��", e.user());
        assertEquals("203.0.113.7", e.srcIp());
    }

    @ParameterizedTest(name = "[{index}] clock {0}, line ''{1}'' -> {2}")
    @CsvSource({
        // C8: a December line read in early January belongs to the previous year
        "2027-01-02T00:00:00Z, Dec 31 23:59:59, 2026-12-31T23:59:59Z",
        "2027-01-05T08:00:00Z, Dec 28 10:00:00, 2026-12-28T10:00:00Z",
        // same day / today: current year
        "2027-01-01T00:00:00Z, Jan  1 00:00:00, 2027-01-01T00:00:00Z",
        // exactly one day ahead is tolerated (clock skew), one second more is moved back a year
        "2027-01-01T00:00:00Z, Jan  2 00:00:00, 2027-01-02T00:00:00Z",
        "2027-01-01T00:00:00Z, Jan  2 00:00:01, 2026-01-02T00:00:01Z",
        // ordinary cases
        "2026-11-01T00:00:00Z, Oct 28 09:14:02, 2026-10-28T09:14:02Z",
        "2026-06-15T12:00:00Z, Dec 25 10:00:00, 2025-12-25T10:00:00Z"
    })
    @DisplayName("Classic syslog dates get the current year, or the previous one if more than a day in the future (C8)")
    void yearRollover(String now, String stamp, String expected) {
        AuthLogParser p = parserAt(now, ZoneOffset.UTC);
        List<SecurityEvent> events = p.parse(List.of(stamp + " web01 sshd[1]: Connection closed"), "auth.log");
        assertEquals(Instant.parse(expected), events.get(0).timestamp());
    }

    @Test
    @DisplayName("A Feb 29 line read in January after a leap year is placed in that leap year, not dropped")
    void leapDayReadInTheFollowingJanuaryUsesThePreviousYear() {
        AuthLogParser p = parserAt("2029-01-10T00:00:00Z", ZoneOffset.UTC);
        List<SecurityEvent> events = p.parse(List.of("Feb 29 12:00:00 web01 sshd[1]: Connection closed"), "auth.log");
        assertEquals(1, events.size());
        assertEquals(Instant.parse("2028-02-29T12:00:00Z"), events.get(0).timestamp());
    }

    @Test
    @DisplayName("Feb 29 when neither the current nor the previous year is a leap year is skipped")
    void leapDayWithoutAnyLeapYearIsSkipped() {
        AuthLogParser p = parserAt("2027-06-01T00:00:00Z", ZoneOffset.UTC);
        assertTrue(p.parse(List.of("Feb 29 12:00:00 web01 sshd[1]: x"), "auth.log").isEmpty());
    }

    @Test
    @DisplayName("A future Feb 29 in a leap year is skipped, not rolled back to a made-up Feb 28")
    void futureLeapDayIsNotTurnedIntoFeb28() {
        AuthLogParser p = parserAt("2028-01-10T00:00:00Z", ZoneOffset.UTC);
        assertTrue(p.parse(List.of("Feb 29 12:00:00 web01 sshd[1]: x"), "auth.log").isEmpty());
    }

    @Test
    @DisplayName("The year comes from the log time zone: 03:00 UTC on Jan 1 is still Dec 31 in Toronto (C8 + C14)")
    void yearIsTakenInTheLogTimeZone() {
        AuthLogParser p = parserAt("2027-01-01T03:00:00Z", ZoneId.of("America/Toronto"));
        SecurityEvent e = p.parse(List.of("Dec 31 21:00:00 web01 sshd[1]: x"), "auth.log").get(0);
        assertEquals(Instant.parse("2027-01-01T02:00:00Z"), e.timestamp());
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @CsvSource({
        "Oct 28 09:14:02,                  2026-10-28T09:14:02Z",
        "Oct  8 09:14:02,                  2026-10-08T09:14:02Z",
        "2026-10-28T09:14:02,              2026-10-28T09:14:02Z",
        "2026-10-28T09:14:02Z,             2026-10-28T09:14:02Z",
        "2026-10-28T09:14:02+00:00,        2026-10-28T09:14:02Z",
        "2026-10-28T11:14:02+02:00,        2026-10-28T09:14:02Z",
        "2026-10-28T09:14:02.123456+00:00, 2026-10-28T09:14:02.123456Z"
    })
    @DisplayName("Classic and ISO-8601 syslog prefixes give the same instant and fields")
    void classicAndIsoPrefixes(String stamp, String expected) {
        SecurityEvent e = parseOne(stamp + " web01 sshd[2231]: Failed password for root from 203.0.113.7 port 51022 ssh2");
        assertEquals(Instant.parse(expected), e.timestamp());
        assertEquals("web01", e.host());
        assertEquals("sshd", e.attribute("program"));
        assertEquals("2231", e.attribute("pid"));
        assertEquals(SecurityEvent.AUTH_FAILURE, e.category());
    }

    @Test
    @DisplayName("An ISO time without an offset is read in the configured zone")
    void isoTimeWithoutOffsetUsesTheConfiguredZone() {
        AuthLogParser p = parserAt("2026-11-01T00:00:00Z", ZoneOffset.ofHours(2));
        SecurityEvent e = p.parse(List.of("2026-10-28T11:14:02 web01 sshd[1]: x"), "auth.log").get(0);
        assertEquals(Instant.parse("2026-10-28T09:14:02Z"), e.timestamp());
    }

    @ParameterizedTest(name = "[{index}] skipped: {0}")
    @ValueSource(strings = {
        "Feb 30 10:00:00 web01 sshd[1]: impossible date",
        "Oct 32 10:00:00 web01 sshd[1]: day 32",
        "Oct 0 10:00:00 web01 sshd[1]: day 0",
        "Oct 28 24:00:00 web01 sshd[1]: hour 24",
        "Oct 28 09:61:00 web01 sshd[1]: minute 61",
        "Foo 28 09:14:02 web01 sshd[1]: unknown month",
        "OCT 28 09:14:02 web01 sshd[1]: upper-case month",
        "2026-13-01T00:00:00 web01 sshd[1]: month 13",
        "2026-10-28Tnonsense web01 sshd[1]: bad ISO time",
        "Oct 28 09:14:02 web01",
        "Oct 28 09:14:02 web01 sshd[1] no colon after the program",
        "28 Oct 09:14:02 web01 sshd[1]: day first",
        "random text that is not syslog"
    })
    @DisplayName("Lines with an impossible date or no syslog prefix are skipped, the rest is kept")
    void invalidLineIsSkipped(String bad) {
        List<SecurityEvent> events = parser.parse(List.of(FAILED, bad, FAILED), "auth.log");
        assertEquals(List.of("auth.log:1", "auth.log:3"), events.stream().map(SecurityEvent::id).toList());
    }

    @ParameterizedTest(name = "[{index}] {1}")
    @CsvSource(delimiter = '|', value = {
        "Failed password for root from 2001:db8::7 port 22 ssh2          | 2001:db8::7 | auth_failure",
        "Accepted publickey for alice from ::1 port 50122 ssh2           | ::1         | auth_success",
        "Failed password for invalid user admin from ::ffff:203.0.113.7 port 22 ssh2 | ::ffff:203.0.113.7 | auth_failure",
        "Invalid user oracle from fe80::1%eth0 port 4242                 | fe80::1%eth0 | other"
    })
    @DisplayName("IPv6 source addresses are extracted whole")
    void ipv6SourceAddress(String message, String ip, String category) {
        SecurityEvent e = parseOne("Oct 28 09:14:02 web01 sshd[1]: " + message);
        assertEquals(ip, e.srcIp());
        assertEquals(category, e.category());
    }

    @Test
    @DisplayName("A line without a pid or recognised message has null pid/user/srcIp and category other")
    void missingOptionalPartsAreNull() {
        SecurityEvent e = parseOne("Oct 28 09:14:02 web01 systemd-logind: New session 4 of user alice.");
        assertEquals("systemd-logind", e.attribute("program"));
        assertNull(e.attribute("pid"));
        assertNull(e.user());
        assertNull(e.srcIp());
        assertEquals(SecurityEvent.OTHER, e.category());
        assertEquals("New session 4 of user alice.", e.message());
    }

    @ParameterizedTest(name = "[{index}] {1}: {0}")
    @CsvSource(delimiter = '|', value = {
        "sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2                  | auth_failure | root",
        "sshd[1]: Failed publickey for git from 203.0.113.7 port 22 ssh2                  | auth_failure | git",
        "sshd[1]: Failed password for invalid user test from 203.0.113.7 port 22 ssh2     | auth_failure | test",
        "sshd[1]: Accepted password for alice from 192.168.1.20 port 22 ssh2              | auth_success | alice",
        "sshd[1]: Invalid user test from 203.0.113.7 port 22                               | other        | test",
        "sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash       | privilege    | alice",
        "sudo:    bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh | privilege  | bob",
        "su[9]: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash                  | other        | ''",
        "sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001          | other        | ''",
        "CRON[1802]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0) | other       | ''"
    })
    @DisplayName("Messages map to the C6 categories; only the sudo program gives privilege events")
    void messagesMapToCategory(String programAndMessage, String category, String user) {
        SecurityEvent e = parseOne("Oct 28 09:14:02 web01 " + programAndMessage);
        assertEquals(category, e.category());
        assertEquals(user.isEmpty() ? null : user, e.user());
    }
}
