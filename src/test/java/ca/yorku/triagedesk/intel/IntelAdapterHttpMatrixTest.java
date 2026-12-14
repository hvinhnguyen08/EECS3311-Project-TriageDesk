package ca.yorku.triagedesk.intel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ca.yorku.triagedesk.domain.Ioc;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Integration tests of the Template Method adapters against a real local HTTP server
 * (com.sun.net.httpserver on an ephemeral port): every HTTP outcome must become either an
 * IntelResult or a ThreatIntelException with a message the analyst can act on, never a
 * crash, and never a message containing the API key.
 */
class IntelAdapterHttpMatrixTest {

    private static final String KEY = "secret-test-key-123";
    private static final Duration SHORT_TIMEOUT = Duration.ofMillis(300);

    private static final String ABUSE_OK = "{\"data\":{\"ipAddress\":\"203.0.113.7\",\"abuseConfidenceScore\":87,"
            + "\"totalReports\":120,\"usageType\":\"\",\"countryCode\":null}}";
    private static final String VT_OK = "{\"data\":{\"attributes\":{\"last_analysis_stats\":"
            + "{\"malicious\":45,\"suspicious\":0,\"harmless\":45,\"undetected\":0}}}}";

    private HttpServer server;
    private ExecutorService executor;
    private final AtomicInteger requests = new AtomicInteger();
    private volatile int status = 200;
    private volatile String body = "{}";
    private volatile long delayMillis;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        executor = Executors.newCachedThreadPool();
        server.setExecutor(executor);
        server.createContext("/", ex -> {
            requests.incrementAndGet();
            try {
                if (delayMillis > 0) {
                    Thread.sleep(delayMillis);
                }
                byte[] b = body.getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(b);
                }
            } catch (InterruptedException | IOException e) {
                // the client gave up (timeout test) or the server is stopping
            } finally {
                ex.close();
            }
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
        executor.shutdownNow();
    }

    private String base() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/api/";
    }

    private RestIntelAdapter abuse() {
        return new AbuseIpDbAdapter(base(), KEY, HttpClient.newHttpClient(), SHORT_TIMEOUT);
    }

    private RestIntelAdapter vt() {
        return new VirusTotalAdapter(base(), KEY, HttpClient.newHttpClient(), SHORT_TIMEOUT);
    }

    private RestIntelAdapter adapter(String name) {
        return name.equals("AbuseIPDB") ? abuse() : vt();
    }

    private ThreatIntelException failure(String adapterName) {
        RestIntelAdapter adapter = adapter(adapterName);
        ThreatIntelException e = assertThrows(ThreatIntelException.class, () -> adapter.lookup(Ioc.IP, "203.0.113.7"));
        assertFalse(e.getMessage().contains(KEY), "the API key must never appear in an error");
        return e;
    }

    @Test
    @DisplayName("200 with a valid AbuseIPDB body: score taken as is, null country and empty usage left out")
    void abuseIpDbValidBody() {
        body = ABUSE_OK;

        IntelResult r = abuse().lookup(Ioc.IP, "203.0.113.7");

        assertEquals(87, r.score());
        assertEquals("confidence 87%, 120 reports", r.summary());
    }

    @Test
    @DisplayName("AbuseIPDB scores outside 0-100 are clamped instead of failing")
    void abuseIpDbScoreIsClamped() {
        body = "{\"data\":{\"abuseConfidenceScore\":150,\"totalReports\":1}}";
        assertEquals(100, abuse().lookup(Ioc.IP, "203.0.113.7").score());

        body = "{\"data\":{\"abuseConfidenceScore\":-5,\"totalReports\":1}}";
        assertEquals(0, abuse().lookup(Ioc.IP, "203.0.113.7").score());
    }

    @Test
    @DisplayName("200 with a valid VirusTotal body: 45 of 90 engines is a score of 50")
    void virusTotalValidBody() {
        body = VT_OK;

        IntelResult r = vt().lookup(Ioc.DOMAIN, "evil.example.com");

        assertEquals(50, r.score());
        assertEquals("45/90 engines flag it as malicious", r.summary());
    }

    @Test
    @DisplayName("VirusTotal with no engine results (all zero) scores 0 instead of dividing by zero")
    void virusTotalNoEngines() {
        body = "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":0,\"harmless\":0}}}}";

        IntelResult r = vt().lookup(Ioc.HASH, "d41d8cd98f00b204e9800998ecf8427e");

        assertEquals(0, r.score());
        assertEquals("0/0 engines flag it as malicious", r.summary());
    }

    @ParameterizedTest(name = "{0}: HTTP 401")
    @ValueSource(strings = {"AbuseIPDB", "VirusTotal"})
    @DisplayName("401 means the API key was rejected")
    void unauthorized(String name) {
        status = 401;
        body = "{\"errors\":[{\"detail\":\"Authentication failed\"}]}";

        assertEquals("API key rejected (HTTP 401)", failure(name).getMessage());
    }

    @Test
    @DisplayName("403 is reported like 401 (forbidden key)")
    void forbidden() {
        status = 403;

        assertEquals("API key rejected (HTTP 403)", failure("VirusTotal").getMessage());
    }

    @Test
    @DisplayName("404 from AbuseIPDB is an error, 404 from VirusTotal is \"not known\" with score 0")
    void notFoundDependsOnTheService() {
        status = 404;
        body = "{\"error\":{\"code\":\"NotFoundError\"}}";

        assertEquals("not found (HTTP 404)", failure("AbuseIPDB").getMessage());
        IntelResult r = vt().lookup(Ioc.URL, "https://evil.example.com/x");
        assertEquals(0, r.score());
        assertEquals("not known to VirusTotal", r.summary());
    }

    @ParameterizedTest(name = "{0}: HTTP 429")
    @ValueSource(strings = {"AbuseIPDB", "VirusTotal"})
    @DisplayName("429 is reported as a rate limit, separately from other errors (C21)")
    void rateLimited(String name) {
        status = 429;
        body = "{\"errors\":[{\"detail\":\"Daily rate limit of 1000 requests exceeded\"}]}";

        assertEquals("rate limit reached (HTTP 429)", failure(name).getMessage());
    }

    @ParameterizedTest(name = "{0}: HTTP 500")
    @ValueSource(strings = {"AbuseIPDB", "VirusTotal"})
    @DisplayName("500 is a service error")
    void serverError(String name) {
        status = 500;
        body = "<html>Internal Server Error</html>";

        assertEquals("service error (HTTP 500)", failure(name).getMessage());
    }

    @Test
    @DisplayName("A redirect (3xx) that is not followed is a service error, not a parse attempt")
    void redirectIsAnError() {
        status = 302;
        body = "";

        assertEquals("service error (HTTP 302)", failure("AbuseIPDB").getMessage());
    }

    @ParameterizedTest(name = "{0}: slow server")
    @ValueSource(strings = {"AbuseIPDB", "VirusTotal"})
    @DisplayName("A server slower than the client timeout gives a timeout error quickly")
    void timeout(String name) {
        delayMillis = 3_000;
        body = name.equals("AbuseIPDB") ? ABUSE_OK : VT_OK;

        long start = System.nanoTime();
        ThreatIntelException e = failure(name);
        long elapsedMillis = (System.nanoTime() - start) / 1_000_000;

        assertEquals("timeout after 300 ms", e.getMessage());
        assertInstanceOf(HttpTimeoutException.class, e.getCause());
        assertTrue(elapsedMillis < 2_500, "gave up after " + elapsedMillis + " ms, not after the server answered");
    }

    @ParameterizedTest(name = "{0}: malformed body \"{1}\"")
    @MethodSource("malformedBodies")
    @DisplayName("A 200 with a malformed or incomplete body is an \"unexpected response\" error")
    void malformedBody(String name, String json) {
        body = json;

        ThreatIntelException e = failure(name);

        assertEquals("unexpected response", e.getMessage());
        assertInstanceOf(IllegalArgumentException.class, e.getCause());
    }

    static Stream<Arguments> malformedBodies() {
        String a = "AbuseIPDB";
        String b = "VirusTotal";
        return Stream.of(
                Arguments.of("AbuseIPDB", a, "not json at all"),
                Arguments.of("AbuseIPDB", a, "{\"data\":{\"totalReports\":3}}"),
                Arguments.of("AbuseIPDB", a, "{\"data\":"),
                Arguments.of("AbuseIPDB", a, ""),
                Arguments.of("VirusTotal", b, "<html>maintenance</html>"),
                Arguments.of("VirusTotal", b, "{\"data\":{\"attributes\":{}}}"),
                Arguments.of("VirusTotal", b, "{\"data\":{\"attributes\":{\"last_analysis_stats\":[1,2]}}}"),
                Arguments.of("VirusTotal", b, ""));
    }

    @Test
    @DisplayName("An unsupported indicator type is refused before any request is sent")
    void unsupportedTypeSendsNothing() {
        ThreatIntelException e = assertThrows(ThreatIntelException.class, () -> abuse().lookup(Ioc.DOMAIN, "evil.example.com"));

        assertEquals("AbuseIPDB cannot rate domain indicators", e.getMessage());
        assertEquals(0, requests.get());
    }

    @Test
    @DisplayName("Trailing slashes in the injected base URL do not produce a double slash in the request")
    void baseUrlTrailingSlashes() throws IOException {
        HttpServer probe = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        StringBuilder path = new StringBuilder();
        probe.createContext("/", ex -> {
            path.append(ex.getRequestURI().getRawPath());
            byte[] b = VT_OK.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(b);
            }
        });
        probe.start();
        try {
            new VirusTotalAdapter("http://127.0.0.1:" + probe.getAddress().getPort() + "/v3///", KEY,
                    HttpClient.newHttpClient(), SHORT_TIMEOUT).lookup(Ioc.IP, "203.0.113.7");
        } finally {
            probe.stop(0);
        }
        assertEquals("/v3/ip_addresses/203.0.113.7", path.toString());
    }
}
