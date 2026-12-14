Integrated `java -jar target/triagedesk.jar --eval-session`. Each session imports the three bundled samples, runs detections to seed three open cases, and retains the last 10 turns. The eval path adds read-only `list_cases` and `get_case` tools while preserving the existing `ask`, CLI, and GUI paths.

Each input has a 95-second deadline. Malformed requests exit nonzero. Model failures and timeouts return a JSON answer so the session can continue. OpenTelemetry records model and tool calls under the agent invocation and sets `telemetry_export_ok` only after confirming delivery.

The full Maven test run passed with 1,153 tests passed and three opt-in GUI snapshot tests skipped. Packaging passed. The shaded JAR returned exactly one JSON line with the matching ID under `LLM_PROVIDER=mock`, and a local OTLP receiver confirmed trace delivery. A separate malformed-input run exited with code 1 and empty stdout.

**Files changed or added**

- Build and entry point · `pom.xml`, `TriageDeskCli.java`
- Agent and facade · `SocAgent.java`, `SocAssistant.java`, `Prompts.java`, `OpenAiClient.java`, `AgentObserver.java`
- Case tools · `ListCasesTool.java`, `GetCaseTool.java`, `CaseSummary.java`
- Evaluation · `EvalMain.java`, `EvalTrace.java`
- Tests · `EvalMainTest.java`, `EvalTraceTest.java`, `CaseToolsTest.java`

No commit was made. The smoke test ran from `target` to avoid loading the repository’s `.env`.