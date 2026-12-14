package ca.yorku.triagedesk.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Configuration loading with a temporary .env file (never the real one) and an injected
 * environment map: defaults, precedence, invalid values and their warnings.
 */
class AppConfigBoundaryTest {

    @TempDir
    Path dir;

    private Path env(String content) throws IOException {
        Path f = dir.resolve(".env");
        Files.writeString(f, content, StandardCharsets.UTF_8);
        return f;
    }

    @Test
    @DisplayName("A missing .env file gives every documented default and no warnings")
    void missingEnvFileGivesDefaults() {
        AppConfig c = AppConfig.load(dir.resolve(".env"), Map.of());

        assertEquals("mock", c.getLlmProvider());
        assertTrue(c.useMockLlm());
        assertEquals("https://api.openai.com/v1", c.getLlmBaseUrl());
        assertEquals("gpt-4o-mini", c.getLlmModel());
        assertEquals(6, c.getLlmMaxSteps());
        assertEquals(Duration.ofSeconds(60), c.getLlmTimeout());
        assertEquals(Path.of("./data"), c.getDataDir());
        assertEquals(ZoneOffset.UTC, c.getLogTimeZone());
        assertEquals(7, c.getWazuhMinLevel());
        assertEquals(10, c.getBruteForceThreshold());
        assertEquals(Duration.ofMinutes(5), c.getBruteForceWindow());
        assertEquals(5, c.getSuccessAfterFailureMinFailures());
        assertEquals(Duration.ofMinutes(10), c.getSuccessAfterFailureWindow());
        assertEquals(30, c.getWebScanThreshold());
        assertEquals(Duration.ofMinutes(2), c.getWebScanWindow());
        assertEquals(List.of(), c.getWarnings());
    }

    @Test
    @DisplayName("A directory named .env is not read as a file")
    void envDirectoryIsIgnored() throws IOException {
        Files.createDirectory(dir.resolve(".env"));

        assertEquals(6, AppConfig.load(dir.resolve(".env"), Map.of()).getLlmMaxSteps());
    }

    @Test
    @DisplayName("Environment variables override the file; blank environment values do not erase file values")
    void environmentPrecedence() throws IOException {
        Path f = env("LLM_MODEL=file-model\nDETECT_BRUTE_FORCE_THRESHOLD=4\nLLM_MAX_STEPS=3\n");
        Map<String, String> environment = new HashMap<>();
        environment.put("LLM_MODEL", "env-model");
        environment.put("DETECT_BRUTE_FORCE_THRESHOLD", "  ");
        environment.put("LLM_MAX_STEPS", null);

        AppConfig c = AppConfig.load(f, environment);

        assertEquals("env-model", c.getLlmModel());
        assertEquals(4, c.getBruteForceThreshold());
        assertEquals(3, c.getLlmMaxSteps());
    }

    @Test
    @DisplayName("Empty values in .env (KEY=) mean 'not set' and give the default, not an empty setting")
    void emptyValuesInEnvFileUseDefaults() throws IOException {
        Path f = env("LLM_PROVIDER=\nLLM_BASE_URL=\nLLM_MODEL=\"\"\nTRIAGEDESK_DATA_DIR=\nLOG_TIMEZONE=\nLLM_MAX_STEPS=\n");

        AppConfig c = AppConfig.load(f, Map.of());

        assertTrue(c.useMockLlm(), "an empty LLM_PROVIDER must not switch to a real service");
        assertEquals("https://api.openai.com/v1", c.getLlmBaseUrl());
        assertEquals("gpt-4o-mini", c.getLlmModel());
        assertEquals(Path.of("./data"), c.getDataDir());
        assertEquals(ZoneOffset.UTC, c.getLogTimeZone());
        assertEquals(6, c.getLlmMaxSteps());
        assertEquals(List.of(), c.getWarnings());
    }

    @Test
    @DisplayName("A UTF-8 byte-order mark (Windows Notepad) does not hide the first setting")
    void byteOrderMarkIsIgnored() throws IOException {
        Path f = env("﻿LLM_PROVIDER=openai\nLLM_MODEL=m\n");

        AppConfig c = AppConfig.load(f, Map.of());

        assertEquals("openai", c.getLlmProvider());
        assertEquals("m", c.getLlmModel());
    }

    @Test
    @DisplayName("Values may contain '=' and '#' without a leading space; ' #' starts a comment")
    void valuesWithEqualsAndHash() throws IOException {
        Path f = env("LLM_BASE_URL=http://localhost:11434/v1?a=b#frag # local Ollama\n=nokey\nLLM_MODEL = spaced \n");

        AppConfig c = AppConfig.load(f, Map.of());

        assertEquals("http://localhost:11434/v1?a=b#frag", c.getLlmBaseUrl());
        assertEquals("spaced", c.getLlmModel());
    }

    @Test
    @DisplayName("A .env file that is not valid UTF-8 is reported with its path, not ignored silently")
    void invalidUtf8IsReported() throws IOException {
        Path f = dir.resolve(".env");
        Files.write(f, new byte[] {'L', 'L', 'M', '_', 'M', 'O', 'D', 'E', 'L', '=', (byte) 0xC3, (byte) 0x28});

        UncheckedIOException e = assertThrows(UncheckedIOException.class, () -> AppConfig.load(f, Map.of()));

        assertTrue(e.getMessage().startsWith("Could not read "), e.getMessage());
    }

    static Stream<Arguments> numericSettings() {
        return Stream.of(
                Arguments.of("LLM_MAX_STEPS", 6, (Function<AppConfig, Object>) AppConfig::getLlmMaxSteps),
                Arguments.of("LLM_TIMEOUT_SECONDS", Duration.ofSeconds(60), (Function<AppConfig, Object>) AppConfig::getLlmTimeout),
                Arguments.of("DETECT_WAZUH_MIN_LEVEL", 7, (Function<AppConfig, Object>) AppConfig::getWazuhMinLevel),
                Arguments.of("DETECT_BRUTE_FORCE_THRESHOLD", 10, (Function<AppConfig, Object>) AppConfig::getBruteForceThreshold),
                Arguments.of("DETECT_BRUTE_FORCE_WINDOW_MINUTES", Duration.ofMinutes(5),
                        (Function<AppConfig, Object>) AppConfig::getBruteForceWindow),
                Arguments.of("DETECT_SUCCESS_AFTER_FAILURE_MIN_FAILURES", 5,
                        (Function<AppConfig, Object>) AppConfig::getSuccessAfterFailureMinFailures),
                Arguments.of("DETECT_SUCCESS_AFTER_FAILURE_WINDOW_MINUTES", Duration.ofMinutes(10),
                        (Function<AppConfig, Object>) AppConfig::getSuccessAfterFailureWindow),
                Arguments.of("DETECT_WEB_SCAN_THRESHOLD", 30, (Function<AppConfig, Object>) AppConfig::getWebScanThreshold),
                Arguments.of("DETECT_WEB_SCAN_WINDOW_MINUTES", Duration.ofMinutes(2),
                        (Function<AppConfig, Object>) AppConfig::getWebScanWindow));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("numericSettings")
    @DisplayName("Every numeric setting falls back to its default with a warning for 0, negatives, decimals, words and overflow")
    void invalidNumbersFallBackWithWarning(String key, Object fallback, Function<AppConfig, Object> getter) {
        for (String bad : List.of("0", "-1", "1.5", "ten", "2147483648", "0x10")) {
            AppConfig c = AppConfig.load(null, Map.of(key, bad));

            assertEquals(fallback, getter.apply(c), key + "=" + bad);
            assertEquals(1, c.getWarnings().size(), key + "=" + bad);
            String warning = c.getWarnings().get(0);
            assertTrue(warning.contains(key) && warning.contains(bad), warning);
        }
    }

    @ParameterizedTest(name = "LLM_MAX_STEPS=\"{0}\" -> {1}")
    @CsvSource({"1, 1", "' 12 ', 12", "2147483647, 2147483647", "+3, 3"})
    @DisplayName("Valid positive numbers are accepted from 1 up to Integer.MAX_VALUE, surrounding blanks ignored")
    void validNumbers(String value, int expected) {
        AppConfig c = AppConfig.load(null, Map.of("LLM_MAX_STEPS", value));

        assertEquals(expected, c.getLlmMaxSteps());
        assertEquals(List.of(), c.getWarnings());
    }

    @ParameterizedTest(name = "LLM_PROVIDER=\"{0}\"")
    @ValueSource(strings = {"mock", "MOCK", " Mock "})
    @DisplayName("The mock provider is recognised whatever its case and spacing")
    void mockProviderIsCaseInsensitive(String value) {
        AppConfig c = AppConfig.load(null, Map.of("LLM_PROVIDER", value));

        assertTrue(c.useMockLlm());
        assertEquals("mock", c.getLlmProvider());
        assertEquals(List.of(), c.getWarnings());
    }

    @Test
    @DisplayName("openai is a known provider and needs no warning")
    void openAiProvider() {
        AppConfig c = AppConfig.load(null, Map.of("LLM_PROVIDER", "OpenAI"));

        assertFalse(c.useMockLlm());
        assertEquals("openai", c.getLlmProvider());
        assertEquals(List.of(), c.getWarnings());
    }

    @ParameterizedTest(name = "LLM_PROVIDER=\"{0}\"")
    @ValueSource(strings = {"anthropic", "mokc", "groq"})
    @DisplayName("An unknown provider is treated as OpenAI-compatible (not mock) and a warning names it")
    void unknownProviderWarns(String value) {
        AppConfig c = AppConfig.load(null, Map.of("LLM_PROVIDER", value));

        assertFalse(c.useMockLlm());
        assertEquals(value, c.getLlmProvider());
        assertEquals(1, c.getWarnings().size());
        assertTrue(c.getWarnings().get(0).contains("LLM_PROVIDER=" + value), c.getWarnings().get(0));
    }

    @ParameterizedTest(name = "LOG_TIMEZONE=\"{0}\"")
    @CsvSource({"UTC, UTC", "America/Toronto, America/Toronto", "+05:00, +05:00", "' Europe/Paris ', Europe/Paris"})
    @DisplayName("Valid time zones (region IDs and offsets) are accepted")
    void validTimeZones(String value, String expected) {
        assertEquals(ZoneId.of(expected), AppConfig.load(null, Map.of("LOG_TIMEZONE", value)).getLogTimeZone());
    }

    @ParameterizedTest(name = "LOG_TIMEZONE=\"{0}\"")
    @ValueSource(strings = {"Mars/Olympus", "EST5", "+25:00", "toronto"})
    @DisplayName("An invalid time zone stops loading with a message that names the setting and gives examples")
    void invalidTimeZone(String value) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> AppConfig.load(null, Map.of("LOG_TIMEZONE", value)));

        assertTrue(e.getMessage().startsWith("LOG_TIMEZONE is not a valid time zone: " + value), e.getMessage());
        assertTrue(e.getMessage().contains("America/Toronto"));
    }

    @Test
    @DisplayName("Warnings never contain an API key, even when a key is set next to an invalid value")
    void warningsNeverContainKeys() {
        AppConfig c = AppConfig.load(null, Map.of("LLM_API_KEY", "sk-secret-value", "LLM_MAX_STEPS", "x",
                "LLM_PROVIDER", "other"));

        assertEquals(2, c.getWarnings().size());
        c.getWarnings().forEach(w -> assertFalse(w.contains("sk-secret-value"), w));
    }
}
