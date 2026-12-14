package ca.yorku.triagedesk.intel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.config.AppConfig;
import ca.yorku.triagedesk.domain.Case;
import ca.yorku.triagedesk.domain.Finding;
import ca.yorku.triagedesk.domain.Ioc;
import ca.yorku.triagedesk.domain.SecurityEvent;
import ca.yorku.triagedesk.domain.Severity;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Cache expiry boundaries, the per-case IOC cap, private-address filtering and provider selection. */
class EnrichmentServiceBoundaryTest {

    private static final Instant NOW = Instant.parse("2026-11-03T12:00:00Z");
    private static final Instant T = Instant.parse("2026-10-28T09:00:00Z");

    @TempDir
    Path dataDir;

    /** A provider whose answer can be changed between calls; records every value it was asked about. */
    private static final class ScriptedProvider implements ThreatIntelProvider {
        final List<String> calls = new ArrayList<>();
        Integer score;

        ScriptedProvider(Integer score) {
            this.score = score;
        }

        public String name() { return "Fake"; }
        public boolean supports(String type) { return true; }
        public IntelResult lookup(String type, String value) {
            calls.add(value);
            if (score == null) {
                throw new ThreatIntelException("timeout after 10 s");
            }
            return new IntelResult(score, "score " + score);
        }
    }

    /** A clock whose time the test moves forward. */
    private static final class MutableClock extends Clock {
        Instant now = NOW;

        public ZoneId getZone() { return ZoneId.of("UTC"); }
        public Clock withZone(ZoneId zone) { return this; }
        public Instant instant() { return now; }
    }

    private static Case caseWithPublicIps(int count) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            events.add(SecurityEvent.builder("e" + i, "b", T.plusSeconds(i))
                    .srcIp("203.0." + (i / 200) + "." + (1 + i % 200)).message("Failed password").build());
        }
        Finding f = new Finding("d", "t", Severity.HIGH, null, null, null, null, null, null, events);
        return new Case("CASE-0001", "t", List.of(f));
    }

    @ParameterizedTest(name = "{0} indicators -> {1} looked up")
    @CsvSource({"0, 0", "1, 1", "19, 19", "20, 20", "21, 20", "45, 20"})
    @DisplayName("At most 20 indicators per case are looked up; the first 20 in order of appearance")
    void iocCapPerCase(int found, int lookedUp) {
        assertEquals(20, EnrichmentService.MAX_IOCS);
        ScriptedProvider p = new ScriptedProvider(5);
        EnrichmentService s = new EnrichmentService(List.of(p), null, Clock.fixed(NOW, ZoneId.of("UTC")));
        Case c = found == 0
                ? new Case("CASE-0001", "t", List.of(new Finding("d", "t", Severity.LOW, null, null, null, null, null, null,
                        List.of(SecurityEvent.builder("e", "b", T).message("nothing").build()))))
                : caseWithPublicIps(found);

        List<Ioc> result = s.enrich(c);

        assertEquals(lookedUp, result.size());
        assertEquals(lookedUp, p.calls.size());
        if (lookedUp > 0) {
            assertEquals("203.0.0.1", p.calls.get(0));
            result.forEach(i -> assertEquals(5, i.score()));
        }
    }

    @ParameterizedTest(name = "{0} is never sent")
    @ValueSource(strings = {"10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.20", "127.0.0.1", "169.254.10.10",
        "100.64.0.1", "0.0.0.0", "255.255.255.255"})
    @DisplayName("Private and reserved addresses are never sent to a provider and are marked unavailable")
    void privateAddressesNeverLeave(String ip) {
        ScriptedProvider p = new ScriptedProvider(90);
        EnrichmentService s = new EnrichmentService(List.of(p), dataDir, Clock.fixed(NOW, ZoneId.of("UTC")));

        Ioc r = s.lookup(Ioc.unscored(Ioc.IP, ip));

        assertEquals(Ioc.UNAVAILABLE, r.score());
        assertEquals("private address: not sent to external services", r.source());
        assertEquals(List.of(), p.calls);
        assertFalse(Files.exists(dataDir.resolve(EnrichmentService.CACHE_FILE)), "nothing to cache");
    }

    @ParameterizedTest(name = "{0} is sent")
    @ValueSource(strings = {"172.15.255.255", "172.32.0.0", "11.0.0.1", "203.0.113.7"})
    @DisplayName("Public addresses just outside the private ranges are looked up")
    void publicAddressesNextToPrivateRangesAreSent(String ip) {
        ScriptedProvider p = new ScriptedProvider(12);
        EnrichmentService s = new EnrichmentService(List.of(p), null, Clock.fixed(NOW, ZoneId.of("UTC")));

        assertEquals(12, s.lookup(Ioc.unscored(Ioc.IP, ip)).score());
        assertEquals(List.of(ip), p.calls);
    }

    @Test
    @DisplayName("The 24 h cache: a hit 1 s before expiry, a new lookup at exactly 24 h, and the new result is cached again")
    void cacheExpiryBoundary() {
        MutableClock clock = new MutableClock();
        ScriptedProvider p = new ScriptedProvider(70);
        EnrichmentService s = new EnrichmentService(List.of(p), dataDir, clock);
        Ioc ip = Ioc.unscored(Ioc.IP, "203.0.113.7");

        s.lookup(ip);
        p.score = 10;
        clock.now = NOW.plus(Duration.ofHours(24)).minusSeconds(1);
        Ioc cached = s.lookup(ip);
        clock.now = NOW.plus(Duration.ofHours(24));
        Ioc refreshed = s.lookup(ip);
        clock.now = NOW.plus(Duration.ofHours(30));
        Ioc cachedAgain = s.lookup(ip);

        assertEquals(70, cached.score());
        assertEquals("Fake: score 70 (cached)", cached.source());
        assertEquals(10, refreshed.score());
        assertEquals("Fake: score 10", refreshed.source());
        assertEquals(10, cachedAgain.score());
        assertEquals(2, p.calls.size());
    }

    @Test
    @DisplayName("Cache keys ignore case: EVIL.example.COM is the same indicator as evil.example.com")
    void cacheKeyIsCaseInsensitive() {
        ScriptedProvider p = new ScriptedProvider(33);
        EnrichmentService s = new EnrichmentService(List.of(p), null, Clock.fixed(NOW, ZoneId.of("UTC")));

        s.lookup(Ioc.unscored(Ioc.DOMAIN, "evil.example.com"));
        Ioc second = s.lookup(Ioc.unscored(Ioc.DOMAIN, "EVIL.example.COM"));

        assertEquals(33, second.score());
        assertEquals("EVIL.example.COM", second.value(), "the indicator keeps its own spelling");
        assertEquals(1, p.calls.size());
    }

    @Test
    @DisplayName("A failure is not cached: the next lookup asks the provider again and caches the success")
    void failureIsRetriedNotCached() throws IOException {
        ScriptedProvider p = new ScriptedProvider(null);
        EnrichmentService s = new EnrichmentService(List.of(p), dataDir, Clock.fixed(NOW, ZoneId.of("UTC")));
        Ioc ip = Ioc.unscored(Ioc.IP, "203.0.113.7");

        Ioc failed = s.lookup(ip);
        assertEquals(Ioc.UNAVAILABLE, failed.score(), "C4: a failed lookup is 'score unavailable'");
        assertEquals("Fake: unavailable (timeout after 10 s)", failed.source());
        assertFalse(Files.exists(dataDir.resolve(EnrichmentService.CACHE_FILE)));

        p.score = 64;
        assertEquals(64, s.lookup(ip).score());
        assertEquals(64, s.lookup(ip).score());
        assertEquals(2, p.calls.size());
        assertTrue(Files.readString(dataDir.resolve(EnrichmentService.CACHE_FILE)).contains("ip:203.0.113.7"));
    }

    @Test
    @DisplayName("A corrupt cache file is ignored and replaced on the next successful lookup")
    void corruptCacheIsIgnored() throws IOException {
        Files.writeString(dataDir.resolve(EnrichmentService.CACHE_FILE), "{ this is not json");
        ScriptedProvider p = new ScriptedProvider(41);

        EnrichmentService s = new EnrichmentService(List.of(p), dataDir, Clock.fixed(NOW, ZoneId.of("UTC")));
        assertEquals(41, s.lookup(Ioc.unscored(Ioc.IP, "203.0.113.7")).score());

        ScriptedProvider later = new ScriptedProvider(1);
        assertEquals(41, new EnrichmentService(List.of(later), dataDir, Clock.fixed(NOW, ZoneId.of("UTC")))
                .lookup(Ioc.unscored(Ioc.IP, "203.0.113.7")).score());
        assertEquals(List.of(), later.calls);
    }

    @ParameterizedTest(name = "AbuseIPDB key \"{0}\", VirusTotal key \"{1}\" -> {2}")
    @CsvSource(delimiter = ';', value = {
        "abuse-key; ''; AbuseIPDB",
        "''; vt-key; VirusTotal",
        "abuse-key; vt-key; AbuseIPDB,VirusTotal",
        "YOUR_LOCAL_API_KEY_HERE; vt-key; VirusTotal",
        "''; '   '; ''"
    })
    @DisplayName("A provider without an API key (blank or the placeholder) is skipped")
    void providersWithoutKeyAreSkipped(String abuseKey, String vtKey, String expected) {
        AppConfig config = AppConfig.load(null, Map.of("ABUSEIPDB_API_KEY", abuseKey, "VIRUSTOTAL_API_KEY", vtKey));

        EnrichmentService s = EnrichmentService.fromConfig(config, null);

        assertEquals(expected.isEmpty() ? List.of() : List.of(expected.split(",")), s.providerNames());
    }
}
