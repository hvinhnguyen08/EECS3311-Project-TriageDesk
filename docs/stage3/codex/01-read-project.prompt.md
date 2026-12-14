Read this repository (TriageDesk, a Java 21 / Maven SOC alert-triage app with a tool-using LLM agent) and the KUMA course template in the extra directory (course-demo: READ-ME-FIRST.txt, java-example/src/main/java/EvalMain.java, EvalTrace.java, ModelMessageBridge.java, DemoCalculator.java, java_session.py, evaluate.py, preflight.py, Dockerfile, requirement.md).
Do NOT change any file. Explain, citing files and methods:
1. The real agent entry point a KUMA evaluation should call (which class/method answers a free-text user question, and how it gets its tools and data).
2. The session state: what must be created once per Case and kept across inputs (agent, conversation memory, event store, cases, data directory), and whether the agent currently keeps multi-turn conversation memory.
3. The model configuration (provider, model, base URL, API key variable names, step limit, timeouts) and how it is loaded.
4. The build command and the runnable JAR (name, Main-Class) and what is needed so `java -jar my-agent.jar --eval-session` reaches an evaluation entry point without the GUI or picocli menu.
5. Gaps vs. the template: OTel capture (our OpenAI client is a custom JDK HttpClient, not the com.openai SDK), Java version in the Dockerfile, assets (sample logs) the image must contain, and anything that would print to stdout.
Answer in concise Markdown.
