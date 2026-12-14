package ca.yorku.triagedesk.cli;

import ca.yorku.triagedesk.config.AppConfig;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import picocli.CommandLine;

/**
 * Runs the CLI in-process against one data folder. Every run builds a new TriageDeskCli,
 * like a new process, so state only survives through the data folder.
 *
 * <p>The configuration never comes from ./.env or the process environment: it is built from
 * the given map only, so the tests use the offline mock LLM, have no threat-intel keys and
 * never reach the network, even on a machine whose working folder holds a real .env.
 */
final class CliHarness {

    /** Offline settings: mock LLM, no API keys. */
    static final Map<String, String> OFFLINE = Map.of("LLM_PROVIDER", "mock");

    /** Output of one CLI run. */
    record Run(int exitCode, String out, String err) {

        /** The whole output, for assertion messages. */
        String both() {
            return "exit=" + exitCode + "\n--- out ---\n" + out + "--- err ---\n" + err;
        }
    }

    private final Path dataDir;
    private final Supplier<AppConfig> config;

    CliHarness(Path dataDir) {
        this(dataDir, OFFLINE);
    }

    CliHarness(Path dataDir, Map<String, String> settings) {
        this.dataDir = dataDir;
        this.config = () -> AppConfig.load(null, settings);
    }

    /** Runs with --data-dir set to this harness's folder. */
    Run run(String... args) {
        List<String> all = new ArrayList<>(List.of("--data-dir", dataDir.toString()));
        all.addAll(List.of(args));
        return runRaw(config, all.toArray(String[]::new));
    }

    /** Runs exactly the given arguments, with the given configuration supplier. */
    static Run runRaw(Supplier<AppConfig> config, String... args) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine cl = TriageDeskCli.commandLine(new TriageDeskCli(config));
        cl.setOut(new PrintWriter(out, true));
        cl.setErr(new PrintWriter(err, true));
        cl.setColorScheme(CommandLine.Help.defaultColorScheme(CommandLine.Help.Ansi.OFF));  // plain text, no escapes
        int code = cl.execute(args);
        return new Run(code, out.toString(), err.toString());
    }
}
