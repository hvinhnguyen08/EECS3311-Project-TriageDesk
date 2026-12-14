package ca.yorku.triagedesk.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.SecurityEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Format detection, parser creation and file reading edge cases of the Factory Method creator. */
class LogParserFactoryBoundaryTest {

    private static final String AUTH_LINE = "Oct 28 09:14:02 web01 sshd[2231]: Failed password for root from 203.0.113.7 port 51022 ssh2";

    private final LogParserFactory factory = new LogParserFactory();

    @TempDir
    Path dir;

    private Path write(String name, String content) throws IOException {
        Path file = dir.resolve(name);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return file;
    }

    @ParameterizedTest(name = "[{index}] {1}: {0}")
    @CsvSource(delimiter = '|', value = {
        "{\"timestamp\":\"2026-10-28T09:00:00Z\"}                                         | wazuh",
        "   {\"timestamp\":\"2026-10-28T09:00:00Z\"}                                      | wazuh",
        "{not valid json but starts like it                                                | wazuh",
        "Oct 28 09:14:02 web01 sshd[2231]: Failed password for root from 203.0.113.7 port 1 ssh2 | auth",
        "Oct  8 09:14:02 web01 CRON[1]: session opened                                     | auth",
        "2026-10-28T09:14:02.123456+00:00 web01 sudo: alice : COMMAND=/bin/ls               | auth",
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 5120            | apache",
        "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 5120 \"-\" \"curl/8.0\" | apache",
        "2001:db8::1 - bob [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 404 -            | apache"
    })
    @DisplayName("The format is detected from the first non-blank line, after leading blank lines")
    void detectsFormatFromFirstNonBlankLine(String firstLine, String expected) {
        assertEquals(expected, factory.detectFormat(List.of("", "   ", "\t", firstLine, "anything else")));
    }

    @Test
    @DisplayName("The first recognised line decides, even if later lines are another format")
    void firstRecognisedLineWins() {
        String apache = "203.0.113.9 - - [28/Oct/2026:10:12:03 +0000] \"GET / HTTP/1.1\" 200 5120";
        assertEquals(LogParserFactory.AUTH, factory.detectFormat(List.of("# header", AUTH_LINE, apache)));
        assertEquals(LogParserFactory.APACHE, factory.detectFormat(List.of(apache, AUTH_LINE)));
    }

    @Test
    @DisplayName("Up to 19 unrecognised lines before a known one are tolerated; the 20th ends the search")
    void unknownLinesBeforeAKnownOneBoundary() {
        List<String> nineteen = new ArrayList<>(Collections.nCopies(19, "# comment"));
        nineteen.add(AUTH_LINE);
        assertEquals(LogParserFactory.AUTH, factory.detectFormat(nineteen));

        List<String> twenty = new ArrayList<>(Collections.nCopies(20, "# comment"));
        twenty.add(AUTH_LINE);
        assertThrows(UnsupportedFormatException.class, () -> factory.detectFormat(twenty));
    }

    @Test
    @DisplayName("Blank lines do not count towards the 20-line detection limit")
    void blankLinesDoNotCountTowardsTheLimit() {
        List<String> lines = new ArrayList<>(Collections.nCopies(500, ""));
        lines.add(AUTH_LINE);
        assertEquals(LogParserFactory.AUTH, factory.detectFormat(lines));
    }

    @Test
    @DisplayName("samples/errors/unsupported-format.txt is rejected with UnsupportedFormatException")
    void unsupportedSampleFileIsRejected() {
        UnsupportedFormatException e = assertThrows(UnsupportedFormatException.class,
                () -> factory.detectFormat(Path.of("samples/errors/unsupported-format.txt")));
        assertTrue(e.getMessage().contains("Unsupported"));
        assertInstanceOf(IllegalArgumentException.class, e, "callers catching IllegalArgumentException still work");
    }

    @ParameterizedTest(name = "[{index}] content {0}")
    @ValueSource(strings = {"", "\n", "\r\n\r\n", "   \n\t\n"})
    @DisplayName("An empty or blank-only file is an unsupported format, not a crash")
    void emptyFileIsUnsupported(String content) throws IOException {
        Path file = write("empty.log", content);
        assertThrows(UnsupportedFormatException.class, () -> factory.detectFormat(file));
        assertThrows(UnsupportedFormatException.class, () -> factory.detectFormat(List.of()));
    }

    @Test
    @DisplayName("A file starting with a UTF-8 byte-order mark is still detected")
    void byteOrderMarkFileIsDetected() throws IOException {
        Path file = dir.resolve("bom.json");
        byte[] text = "{\"timestamp\":\"2026-10-28T09:00:00Z\"}\n".getBytes(StandardCharsets.UTF_8);
        byte[] bytes = new byte[text.length + 3];
        bytes[0] = (byte) 0xEF;
        bytes[1] = (byte) 0xBB;
        bytes[2] = (byte) 0xBF;
        System.arraycopy(text, 0, bytes, 3, text.length);
        Files.write(file, bytes);

        assertEquals(LogParserFactory.WAZUH, factory.detectFormat(file));
    }

    @Test
    @DisplayName("A very long unrecognised line is rejected as unsupported, without a StackOverflowError")
    void veryLongUnknownLineIsUnsupported() {
        String line = "x - - [" + "\"" + "a".repeat(200_000);
        String quoted = "1 2 3 [t] \"" + "a".repeat(200_000) + "\"";
        assertThrows(UnsupportedFormatException.class, () -> factory.detectFormat(List.of(line)));
        assertThrows(UnsupportedFormatException.class, () -> factory.detectFormat(List.of(quoted)));
    }

    @Test
    @DisplayName("readLines splits on LF, CRLF and CR and adds no empty last line")
    void readLinesHandlesAllLineEndings() throws IOException {
        Path file = write("mixed.log", "a\r\nb\nc\rd\n");
        assertEquals(List.of("a", "b", "c", "d"), LogParserFactory.readLines(file));
        assertEquals(List.of(), LogParserFactory.readLines(write("none.log", "")));
    }

    @Test
    @DisplayName("readLines replaces invalid UTF-8 bytes and keeps every line")
    void readLinesReplacesInvalidBytes() throws IOException {
        Path file = dir.resolve("bad.log");
        Files.write(file, new byte[] {'o', 'k', '\n', (byte) 0x80, 'x', (byte) 0xF5, '\n', 'e', 'n', 'd', '\n'});

        List<String> lines = LogParserFactory.readLines(file);

        assertEquals(List.of("ok", "�x�", "end"), lines);
    }

    @ParameterizedTest(name = "[{index}] ''{0}''")
    @ValueSource(strings = {"", "csv", "WAZUH", "Auth", "json", "syslog"})
    @DisplayName("createParser rejects unknown (and wrongly cased) format names")
    void createParserRejectsUnknownFormats(String format) {
        UnsupportedFormatException e = assertThrows(UnsupportedFormatException.class, () -> factory.createParser(format));
        assertTrue(e.getMessage().contains(format));
    }

    @Test
    @DisplayName("The factory passes its time zone to the auth.log parser (C14)")
    void timeZoneIsPassedToAuthLogParser() {
        List<String> lines = List.of("2026-10-28T09:00:00 web01 sshd[1]: Connection closed");

        SecurityEvent utc = new LogParserFactory().createParser(LogParserFactory.AUTH).parse(lines, "a").get(0);
        SecurityEvent toronto = new LogParserFactory(ZoneId.of("America/Toronto"))
                .createParser(LogParserFactory.AUTH).parse(lines, "a").get(0);

        assertEquals(Instant.parse("2026-10-28T09:00:00Z"), utc.timestamp());
        assertEquals(Instant.parse("2026-10-28T13:00:00Z"), toronto.timestamp(), "EDT is UTC-4 on Oct 28");
    }

    @Test
    @DisplayName("The factory's time zone also applies to classic syslog lines (C14)")
    void timeZoneAppliesToClassicSyslogLines() {
        List<String> lines = List.of("Oct 28 09:00:00 web01 sshd[1]: Connection closed");
        SecurityEvent e = new LogParserFactory(ZoneId.of("Asia/Tokyo"))
                .createParser(LogParserFactory.AUTH).parse(lines, "a").get(0);
        // The year depends on the real clock, the time of day does not: 09:00 JST is 00:00 UTC.
        assertEquals("00:00:00", e.timestamp().toString().substring(11, 19));
    }

    @Test
    @DisplayName("Detect + create + parse on the bad-lines sample gives 2 events and 3 skipped lines")
    void endToEndOnTheBadLinesSample() throws IOException {
        Path file = Path.of("samples/errors/alerts-with-bad-lines.json");
        List<String> lines = LogParserFactory.readLines(file);

        String format = factory.detectFormat(lines);
        List<SecurityEvent> events = factory.createParser(format).parse(lines, "x");

        assertEquals(LogParserFactory.WAZUH, format);
        assertEquals(2, events.size());
        assertEquals(3, lines.stream().filter(l -> !l.isBlank()).count() - events.size());
    }
}
