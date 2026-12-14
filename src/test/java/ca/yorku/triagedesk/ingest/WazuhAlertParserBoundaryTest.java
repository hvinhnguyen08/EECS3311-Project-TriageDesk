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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Boundary and invalid-input cases for the Wazuh alerts.json parser. */
class WazuhAlertParserBoundaryTest {

    private static final String GOOD = "{\"timestamp\":\"2026-10-28T09:15:52.871+0000\","
            + "\"rule\":{\"level\":10,\"description\":\"sshd: brute force\",\"id\":\"5712\","
            + "\"mitre\":{\"id\":[\"T1110\"]},\"groups\":[\"syslog\",\"sshd\",\"authentication_failures\"]},"
            + "\"agent\":{\"name\":\"web01\"},\"id\":\"1761.1\",\"data\":{\"srcip\":\"203.0.113.7\",\"srcuser\":\"root\"}}";

    private final WazuhAlertParser parser = new WazuhAlertParser();

    @TempDir
    Path dir;

    private List<SecurityEvent> parseFile(byte[] bytes) throws IOException {
        Path file = dir.resolve("alerts.json");
        Files.write(file, bytes);
        return parser.parse(LogParserFactory.readLines(file), "alerts.json");
    }

    private static String alert(String rest) {
        return "{\"timestamp\":\"2026-10-28T09:00:00Z\"" + (rest.isEmpty() ? "" : "," + rest) + "}";
    }

    @Test
    @DisplayName("No lines, or only blank lines, give no events")
    void emptyOrBlankInputGivesNoEvents() {
        assertTrue(parser.parse(List.of(), "a.json").isEmpty());
        assertTrue(parser.parse(List.of("", "   ", "\t"), "a.json").isEmpty());
    }

    @Test
    @DisplayName("A UTF-8 byte-order mark before the first alert does not lose that alert")
    void byteOrderMarkOnFirstLineKeepsTheFirstAlert() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF});
        out.writeBytes((GOOD + "\n" + GOOD + "\n").getBytes(StandardCharsets.UTF_8));

        List<SecurityEvent> events = parseFile(out.toByteArray());

        assertEquals(2, events.size());
        assertEquals("alerts.json:1", events.get(0).id());
    }

    @Test
    @DisplayName("CRLF line endings (from a file or left on the lines) are tolerated")
    void crlfLineEndingsAreTolerated() throws IOException {
        assertEquals(2, parseFile((GOOD + "\r\n" + GOOD + "\r\n").getBytes(StandardCharsets.UTF_8)).size());
        assertEquals(1, parser.parse(List.of(GOOD + "\r"), "a.json").size());
    }

    @Test
    @DisplayName("A single 1 MB alert line is parsed completely")
    void veryLongLineIsParsed() {
        String big = "x".repeat(1_000_000);
        SecurityEvent e = parser.parse(List.of(alert("\"full_log\":\"" + big + "\"")), "a.json").get(0);
        assertEquals(1_000_000, e.attribute("fullLog").length());
    }

    @Test
    @DisplayName("Invalid UTF-8 bytes inside a value are replaced and the alert is kept")
    void invalidUtf8BytesAreReplacedNotFatal() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("{\"timestamp\":\"2026-10-28T09:00:00Z\",\"rule\":{\"description\":\"bad ".getBytes(StandardCharsets.UTF_8));
        out.writeBytes(new byte[] {(byte) 0xC3, (byte) 0x28, (byte) 0xFF});
        out.writeBytes(" bytes\"}}\n".getBytes(StandardCharsets.UTF_8));
        out.writeBytes((GOOD + "\n").getBytes(StandardCharsets.UTF_8));

        List<SecurityEvent> events = parseFile(out.toByteArray());

        assertEquals(2, events.size());
        assertTrue(events.get(0).message().startsWith("bad "));
        assertTrue(events.get(0).message().contains("�"));
    }

    @Test
    @DisplayName("samples/errors/alerts-with-bad-lines.json: 2 alerts parsed, 3 lines skipped, line numbers kept")
    void sampleFileWithBadLinesGivesExactCounts() throws IOException {
        List<String> lines = LogParserFactory.readLines(Path.of("samples/errors/alerts-with-bad-lines.json"));

        List<SecurityEvent> events = parser.parse(lines, "bad.json");

        long nonBlank = lines.stream().filter(l -> !l.isBlank()).count();
        assertEquals(5, nonBlank);
        assertEquals(2, events.size());
        assertEquals(3, nonBlank - events.size());
        assertEquals(List.of("bad.json:1", "bad.json:5"), events.stream().map(SecurityEvent::id).toList());
    }

    @ParameterizedTest(name = "[{index}] skipped: {0}")
    @ValueSource(strings = {
        "this is not JSON",
        "{truncated",
        "{\"timestamp\":\"2026-10-28T09:00:00Z\"",
        "[1, 2, 3]",
        "null",
        "42",
        "\"just a string\"",
        "{}",
        "{\"rule\":{\"level\":5}}",
        "{\"timestamp\":null}",
        "{\"timestamp\":\"   \"}",
        "{\"timestamp\":\"yesterday\"}",
        "{\"timestamp\":\"2026-02-30T09:00:00Z\"}",
        "{\"timestamp\":{\"nested\":true}}"
    })
    @DisplayName("Malformed alerts are skipped while the good ones around them are kept")
    void malformedAlertIsSkippedBetweenGoodLines(String bad) {
        List<SecurityEvent> events = parser.parse(List.of(GOOD, bad, GOOD), "a.json");

        assertEquals(List.of("a.json:1", "a.json:3"), events.stream().map(SecurityEvent::id).toList());
    }

    @Test
    @DisplayName("An alert with only a timestamp gives an event with null/empty optional fields")
    void alertWithOnlyATimestampHasNullOptionalFields() {
        SecurityEvent e = parser.parse(List.of(alert("")), "a.json").get(0);

        assertEquals(Instant.parse("2026-10-28T09:00:00Z"), e.timestamp());
        assertEquals(WazuhAlertParser.SOURCE, e.source());
        assertNull(e.host());
        assertNull(e.user());
        assertNull(e.srcIp());
        assertNull(e.ruleId());
        assertEquals("", e.message());
        assertEquals(0, e.ruleLevel());
        assertTrue(e.mitreIds().isEmpty());
        assertTrue(e.attributes().isEmpty());
        assertEquals(SecurityEvent.ALERT, e.category());
    }

    @ParameterizedTest(name = "[{index}] srcip {0}")
    @ValueSource(strings = {"2001:db8::7", "::1", "fe80::1ff:fe23:4567:890a", "::ffff:203.0.113.7"})
    @DisplayName("IPv6 source addresses are kept as given")
    void ipv6SourceAddressIsKept(String ip) {
        SecurityEvent e = parser.parse(List.of(alert("\"data\":{\"srcip\":\"" + ip + "\"}")), "a.json").get(0);
        assertEquals(ip, e.srcIp());
    }

    @ParameterizedTest(name = "[{index}] groups [{0}] -> {1}")
    @CsvSource(delimiter = '|', value = {
        "syslog;sshd;authentication_failed  | auth_failure",
        "syslog;sshd;authentication_failures | auth_failure",
        "web;invalid_login                  | auth_failure",
        "syslog;sshd;authentication_success | auth_success",
        "syslog;sudo                        | privilege",
        "sudo;authentication_failed         | auth_failure",
        "ossec;syscheck                     | alert",
        "''                                 | alert"
    })
    @DisplayName("Wazuh rule groups map to the C6 categories (failure wins over sudo)")
    void groupsMapToCategory(String groups, String category) {
        String json = Arrays.stream(groups.split(";")).filter(g -> !g.isBlank())
                .map(g -> "\"" + g + "\"").reduce((a, b) -> a + "," + b).orElse("");
        SecurityEvent e = parser.parse(List.of(alert("\"rule\":{\"groups\":[" + json + "]}")), "a.json").get(0);
        assertEquals(category, e.category());
    }

    @ParameterizedTest(name = "[{index}] {0} -> {1}")
    @CsvSource(delimiter = '|', value = {
        "\"srcuser\":\"alice\",\"dstuser\":\"root\",\"user\":\"bob\" | alice",
        "\"dstuser\":\"root\",\"user\":\"bob\"                     | root",
        "\"user\":\"bob\"                                          | bob",
        "\"srcuser\":\"\",\"dstuser\":\"root\"                     | root"
    })
    @DisplayName("The user is srcuser, else dstuser, else user (blank values count as missing)")
    void userFieldPrecedence(String data, String expectedUser) {
        SecurityEvent e = parser.parse(List.of(alert("\"data\":{" + data + "}")), "a.json").get(0);
        assertEquals(expectedUser, e.user());
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @CsvSource({
        "2026-10-28T09:00:00.000+0000, 2026-10-28T09:00:00Z",
        "2026-10-28T04:00:00.000-0500, 2026-10-28T09:00:00Z",
        "2026-10-28T14:30:00+0530,     2026-10-28T09:00:00Z",
        "2026-10-28T09:00:00+00:00,    2026-10-28T09:00:00Z",
        "2026-10-28T09:00:00Z,         2026-10-28T09:00:00Z"
    })
    @DisplayName("Timestamp offsets with and without a colon give the same instant")
    void timestampOffsetsAreNormalised(String timestamp, String expected) {
        String line = "{\"timestamp\":\"" + timestamp + "\"}";
        assertEquals(Instant.parse(expected), parser.parse(List.of(line), "a.json").get(0).timestamp());
    }

    @Test
    @DisplayName("Line numbers in event IDs count blank lines, so IDs are stable on re-import")
    void blankLinesStillCountForEventIds() {
        List<String> lines = new ArrayList<>(List.of("", GOOD, "   ", GOOD));
        assertEquals(List.of("a.json:2", "a.json:4"),
                parser.parse(lines, "a.json").stream().map(SecurityEvent::id).toList());
    }
}
