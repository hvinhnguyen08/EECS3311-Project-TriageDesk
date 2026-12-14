package ca.yorku.triagedesk.intel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import ca.yorku.triagedesk.domain.Ioc;
import ca.yorku.triagedesk.domain.SecurityEvent;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Boundary and invalid-input cases of the regular-expression IOC extraction and the private-range check. */
class IocExtractorBoundaryTest {

    private static final Instant T = Instant.parse("2026-10-28T09:00:00Z");

    private static SecurityEvent msg(String message) {
        return SecurityEvent.builder("e", "b", T).message(message).build();
    }

    private static List<String> extract(String... messages) {
        return IocExtractor.extract(java.util.Arrays.stream(messages).map(IocExtractorBoundaryTest::msg).toList())
                .stream().map(i -> i.type() + ":" + i.value()).toList();
    }

    @ParameterizedTest(name = "{0} is a valid IPv4 address")
    @ValueSource(strings = {"0.0.0.0", "255.255.255.255", "1.2.3.4", "203.0.113.7", "199.249.230.1", "250.250.250.250"})
    @DisplayName("Every octet from 0 to 255 is accepted, including the all-zero and all-255 edge values")
    void edgeOctetValuesAreAccepted(String ip) {
        assertEquals(List.of("ip:" + ip), extract("connection from " + ip + " port 22"));
        assertEquals(Ioc.IP, IocExtractor.classify(ip));
    }

    @ParameterizedTest(name = "\"{0}\" is not an IPv4 address")
    @ValueSource(strings = {"256.1.1.1", "1.256.1.1", "1.1.1.256", "300.300.300.300", "1.2.3", "1.2.3.4.5",
        "01.2.3.4", "1..2.3", "1.2.3.-4"})
    @DisplayName("Out-of-range octets, too few or too many octets and leading zeros are rejected")
    void invalidAddressesAreNotExtracted(String text) {
        assertEquals(List.of(), extract("value " + text + " seen"));
    }

    @Test
    @DisplayName("An address followed by sentence punctuation or a port is still found")
    void addressFollowedByPunctuationOrPort() {
        assertEquals(List.of("ip:203.0.113.7", "ip:198.51.100.9", "ip:192.0.2.1"),
                extract("from 203.0.113.7. Then 198.51.100.9:443, and (192.0.2.1)"));
    }

    @ParameterizedTest(name = "{0} private={1}")
    @CsvSource({
        // 10/8
        "9.255.255.255, false", "10.0.0.0, true", "10.255.255.255, true", "11.0.0.0, false",
        // 172.16/12: 172.15.x and 172.32.x are just outside
        "172.15.255.255, false", "172.16.0.0, true", "172.31.255.255, true", "172.32.0.0, false",
        // 192.168/16
        "192.167.255.255, false", "192.168.0.0, true", "192.168.255.255, true", "192.169.0.0, false",
        // 127/8 loopback, 169.254/16 link-local, 100.64/10 carrier-grade NAT
        "127.0.0.1, true", "127.255.255.254, true", "126.255.255.255, false",
        "169.254.0.1, true", "100.63.255.255, false", "100.64.0.0, true", "100.127.255.255, true",
        // multicast
        "224.0.0.1, true", "239.255.255.255, true",
        // reserved: 0/8 ("this network"), 240/4 and the limited broadcast are never routed on the internet
        "0.0.0.0, true", "0.1.2.3, true", "240.0.0.1, true", "255.255.255.255, true",
        // documentation ranges used by the sample data stand for public attackers
        "203.0.113.7, false", "198.51.100.23, false", "8.8.8.8, false"
    })
    @DisplayName("Private, loopback, link-local, CGNAT, multicast and reserved ranges are flagged at their exact edges")
    void privateAndReservedRangeBoundaries(String ip, boolean expected) {
        assertEquals(expected, IocExtractor.isPrivateIp(ip), ip);
    }

    @ParameterizedTest(name = "isPrivateIp(\"{0}\") is false")
    @ValueSource(strings = {"", "localhost", "10.0.0", "fe80::1", "999.1.1.1"})
    @DisplayName("Values that are not IPv4 literals are never reported as private (and never cause a DNS lookup)")
    void nonAddressesAreNotPrivate(String value) {
        assertEquals(false, IocExtractor.isPrivateIp(value));
    }

    @Test
    @DisplayName("URLs keep their port, path and query string; the domain is the host without the port")
    void urlWithPortAndQueryString() {
        assertEquals(List.of(
                        "url:http://evil.example.com:8080/a/b.php?id=1&cmd=whoami",
                        "domain:evil.example.com"),
                extract("GET http://evil.example.com:8080/a/b.php?id=1&cmd=whoami HTTP/1.1"));
    }

    @Test
    @DisplayName("A URL whose host is an IP address yields the IP and the URL but no domain")
    void urlWithIpHost() {
        assertEquals(List.of("ip:203.0.113.50", "url:https://203.0.113.50:8443/payload?x=1"),
                extract("curl https://203.0.113.50:8443/payload?x=1"));
    }

    @Test
    @DisplayName("Trailing punctuation and closing quotes or brackets are not part of a URL")
    void urlDelimiters() {
        assertEquals(List.of("url:https://a.example.org/x", "domain:a.example.org",
                        "url:http://b.example.org/y", "domain:b.example.org"),
                extract("see https://a.example.org/x. or \"http://b.example.org/y\" (done)"));
    }

    @Test
    @DisplayName("Domains are taken only from URLs: file names and bare host names in free text are ignored")
    void domainsOnlyFromUrls() {
        assertEquals(List.of(), extract("wrote backup.zip and ran x.sh against evil.example.com"));
        assertEquals(List.of("url:https://evil.example.com/", "domain:evil.example.com"),
                extract("evil.example.com then https://evil.example.com/"));
    }

    @ParameterizedTest(name = "{0} hex characters -> {1}")
    @CsvSource({
        "31, none", "32, hash", "33, none",
        "39, none", "40, hash", "41, none",
        "63, none", "64, hash", "65, none"
    })
    @DisplayName("Hashes are recognised only at exactly 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters")
    void hashLengths(int length, String expected) {
        String hex = "0123456789abcdef".repeat(5).substring(0, length);
        List<String> found = extract("sum " + hex + " end");
        assertEquals(expected.equals("hash") ? List.of("hash:" + hex) : List.of(), found);
    }

    @Test
    @DisplayName("A 32-character string with a non-hex letter is not a hash")
    void nonHexIsNotAHash() {
        assertEquals(List.of(), extract("id d41d8cd98f00b204e9800998ecf8427g"));
        assertThrows(IllegalArgumentException.class, () -> IocExtractor.classify("d41d8cd98f00b204e9800998ecf8427g"));
    }

    @Test
    @DisplayName("Duplicates are removed case-insensitively and the order of first appearance is kept")
    void deduplication() {
        SecurityEvent withSrc = SecurityEvent.builder("e1", "b", T).srcIp("203.0.113.7")
                .message("Failed password from 203.0.113.7 (hash D41D8CD98F00B204E9800998ECF8427E)").build();
        List<Ioc> iocs = IocExtractor.extract(List.of(withSrc,
                msg("again 203.0.113.7 d41d8cd98f00b204e9800998ecf8427e HTTPS://Evil.Example.com/x https://evil.example.com/x"),
                msg("then 198.51.100.1")));

        assertEquals(List.of("ip:203.0.113.7", "hash:d41d8cd98f00b204e9800998ecf8427e",
                        "url:HTTPS://Evil.Example.com/x", "domain:evil.example.com", "ip:198.51.100.1"),
                iocs.stream().map(i -> i.type() + ":" + i.value()).toList());
        iocs.forEach(i -> assertEquals(Ioc.UNAVAILABLE, i.score(), "extracted indicators are not scored yet"));
    }

    @Test
    @DisplayName("An invalid srcIp field is ignored and no events means no indicators")
    void invalidSrcIpAndEmptyInput() {
        SecurityEvent bad = SecurityEvent.builder("e1", "b", T).srcIp("not-an-ip").message("nothing here").build();
        assertEquals(List.of(), IocExtractor.extract(List.of(bad)));
        assertEquals(List.of(), IocExtractor.extract(List.of()));
    }

    @ParameterizedTest(name = "classify(\"{0}\") is rejected")
    @ValueSource(strings = {"", "   ", "deploy", "1.2.3", "ftp://x.example.com", "-bad-.com"})
    @DisplayName("classify rejects values that are no supported indicator type")
    void classifyRejectsInvalidValues(String value) {
        assertThrows(IllegalArgumentException.class, () -> IocExtractor.classify(value));
    }

    @Test
    @DisplayName("classify(null) is rejected with IllegalArgumentException, not a NullPointerException")
    void classifyNull() {
        assertThrows(IllegalArgumentException.class, () -> IocExtractor.classify(null));
    }
}
