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
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Boundary and invalid-input cases for the Apache/Nginx access-log parser. */
class ApacheLogParserBoundaryTest {

    private static final String COMMON =
            "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET /index.html HTTP/1.1\" 200 5120";
    private static final String COMBINED = COMMON + " \"https://shop.example.com/\" \"Mozilla/5.0 (X11; Linux)\"";

    private final ApacheLogParser parser = new ApacheLogParser();

    @TempDir
    Path dir;

    private List<SecurityEvent> parseFile(byte[] bytes) throws IOException {
        Path file = dir.resolve("access.log");
        Files.write(file, bytes);
        return parser.parse(LogParserFactory.readLines(file), "access.log");
    }

    private SecurityEvent parseOne(String line) {
        List<SecurityEvent> events = parser.parse(List.of(line), "access.log");
        assertEquals(1, events.size(), "expected one event for: " + line);
        return events.get(0);
    }

    @Test
    @DisplayName("No lines, or only blank lines, give no events")
    void emptyOrBlankInputGivesNoEvents() {
        assertTrue(parser.parse(List.of(), "access.log").isEmpty());
        assertTrue(parser.parse(List.of("", " \t "), "access.log").isEmpty());
    }

    @Test
    @DisplayName("A UTF-8 byte-order mark and CRLF line endings do not lose or corrupt lines")
    void byteOrderMarkAndCrlfAreTolerated() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF});
        out.writeBytes((COMBINED + "\r\n" + COMMON + "\r\n").getBytes(StandardCharsets.UTF_8));

        List<SecurityEvent> events = parseFile(out.toByteArray());

        assertEquals(2, events.size());
        assertEquals("203.0.113.9", events.get(0).srcIp());
        assertEquals("Mozilla/5.0 (X11; Linux)", events.get(0).attribute("userAgent"));
        assertEquals("5120", events.get(1).attribute("bytes"), "no trailing \\r left on the last field");
    }

    @Test
    @DisplayName("A request with a 100 000-character URL is parsed, not a StackOverflowError")
    void veryLongRequestLineIsParsed() {
        String path = "/search?q=" + "A".repeat(100_000);
        String line = "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET " + path + " HTTP/1.1\" 414 0 \"-\" \""
                + "B".repeat(50_000) + "\"";

        SecurityEvent e = parseOne(line);

        assertEquals(path, e.attribute("path"));
        assertEquals("414", e.attribute("status"));
        assertEquals(50_000, e.attribute("userAgent").length());
    }

    @Test
    @DisplayName("A request made of 20 000 escaped bytes (\\xNN) is parsed, not a StackOverflowError")
    void longEscapedRequestIsParsed() {
        String request = "\\x16\\x03".repeat(10_000);
        SecurityEvent e = parseOne("203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"" + request + "\" 400 0");
        assertEquals(request, e.attribute("path"));
    }

    @Test
    @DisplayName("Invalid UTF-8 bytes in the user agent are replaced and the request is kept")
    void invalidUtf8BytesAreReplacedNotFatal() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes((COMMON + " \"-\" \"bot").getBytes(StandardCharsets.UTF_8));
        out.writeBytes(new byte[] {(byte) 0xC0, (byte) 0xAF, (byte) 0xFF});
        out.writeBytes("\"\n".getBytes(StandardCharsets.UTF_8));
        out.writeBytes((COMMON + "\n").getBytes(StandardCharsets.UTF_8));

        List<SecurityEvent> events = parseFile(out.toByteArray());

        assertEquals(2, events.size());
        assertTrue(events.get(0).attribute("userAgent").startsWith("bot�"));
    }

    @Test
    @DisplayName("Common log format: no referrer or user agent")
    void commonLogFormatHasNoReferrerOrUserAgent() {
        SecurityEvent e = parseOne(COMMON);
        assertEquals(Instant.parse("2026-10-28T10:12:03Z"), e.timestamp());
        assertEquals("GET", e.attribute("method"));
        assertEquals("/index.html", e.attribute("path"));
        assertEquals("HTTP/1.1", e.attribute("protocol"));
        assertEquals("200", e.attribute("status"));
        assertNull(e.attribute("referrer"));
        assertNull(e.attribute("userAgent"));
        assertEquals("GET /index.html HTTP/1.1 200", e.message());
    }

    @Test
    @DisplayName("Combined log format: referrer and user agent are kept, extra trailing Nginx fields ignored")
    void combinedLogFormatKeepsReferrerAndUserAgent() {
        SecurityEvent combined = parseOne(COMBINED);
        assertEquals("https://shop.example.com/", combined.attribute("referrer"));
        assertEquals("Mozilla/5.0 (X11; Linux)", combined.attribute("userAgent"));

        SecurityEvent nginx = parseOne(COMBINED + " 0.004 \"10.0.0.5:8080\"");
        assertEquals("Mozilla/5.0 (X11; Linux)", nginx.attribute("userAgent"));
    }

    @ParameterizedTest(name = "[{index}] client {0}")
    @ValueSource(strings = {"2001:db8::1", "::1", "::ffff:198.51.100.23", "fe80::1ff:fe23:4567:890a"})
    @DisplayName("IPv6 client addresses are kept as the source IP")
    void ipv6ClientAddress(String ip) {
        SecurityEvent e = parseOne(ip + " - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 512");
        assertEquals(ip, e.srcIp());
        assertTrue(ApacheLogParser.matchesLine(ip + " - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 512"));
    }

    @ParameterizedTest(name = "[{index}] skipped: {0}")
    @ValueSource(strings = {
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\"",
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 20 512",
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" OK 512",
        "203.0.113.9 - - 28/Oct/2026:10:12:03 +0000 \"GET / HTTP/1.1\" 200 512",
        "203.0.113.9 - - [32/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 512",
        "203.0.113.9 - - [28/Okt/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 512",
        "203.0.113.9 - - [28/Oct/2026:10:12:03] \"GET / HTTP/1.1\" 200 512",
        "203.0.113.9 - - [2026-10-28T10:12:03Z] \"GET / HTTP/1.1\" 200 512",
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1 200 512",
        "203.0.113.9 [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 512",
        "not an access log line"
    })
    @DisplayName("Lines with missing fields or an invalid time are skipped, the rest is kept")
    void malformedLineIsSkipped(String bad) {
        List<SecurityEvent> events = parser.parse(List.of(COMMON, bad, COMMON), "access.log");
        assertEquals(List.of("access.log:1", "access.log:3"), events.stream().map(SecurityEvent::id).toList());
    }

    @ParameterizedTest(name = "[{index}] request \"{0}\"")
    @CsvSource(delimiter = '|', value = {
        "GET / HTTP/1.1        | GET  | /        | HTTP/1.1",
        "GET /                 | GET  | /        | ",
        "-                     |      |          | ",
        "\\x16\\x03\\x01       |      | \\x16\\x03\\x01 | ",
        "POST /login.php HTTP/2.0 | POST | /login.php | HTTP/2.0"
    })
    @DisplayName("The request is split into method, path and protocol when it has them")
    void requestParts(String request, String method, String path, String protocol) {
        SecurityEvent e = parseOne("203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"" + request + "\" 400 0");
        assertEquals(method, e.attribute("method"));
        assertEquals(path, e.attribute("path"));
        assertEquals(protocol, e.attribute("protocol"));
    }

    @Test
    @DisplayName("Dashes become null; an authenticated user and a time-zone offset are applied")
    void dashesAuthUserAndOffset() {
        SecurityEvent anonymous = parseOne("10.0.0.1 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 304 -");
        assertNull(anonymous.user());
        assertNull(anonymous.attribute("bytes"));

        SecurityEvent frank = parseOne("10.0.0.1 - frank [28/Oct/2026:15:42:03 +0530] \"GET / HTTP/1.1\" 200 10");
        assertEquals("frank", frank.user());
        assertEquals(Instant.parse("2026-10-28T10:12:03Z"), frank.timestamp());
    }

    @Test
    @DisplayName("Every access-log event has category web_request, whatever the status")
    void everyRequestIsAWebRequest() {
        for (String status : List.of("200", "301", "404", "500")) {
            SecurityEvent e = parseOne("10.0.0.1 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" " + status + " 1");
            assertEquals(SecurityEvent.WEB_REQUEST, e.category());
            assertEquals(ApacheLogParser.SOURCE, e.source());
        }
    }
}
