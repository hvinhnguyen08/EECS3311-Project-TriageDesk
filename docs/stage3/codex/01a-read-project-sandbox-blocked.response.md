I couldn’t read either workspace directory. The shell returned `approval request failed` for read-only commands, including the escalation attempt. No files were changed.

That leaves the exact agent entry point, session lifecycle, model settings, build command, JAR manifest, and template behavior unverified. Based on your description, two integration requirements are already clear:

- `java -jar my-agent.jar --eval-session` needs a dispatch path from the JAR’s `Main-Class` to the evaluation session before GUI startup or picocli menu handling.
- The custom JDK `HttpClient` needs its own model-message trace capture or a bridge into the template’s tracing path. Instrumentation specific to the `com.openai` SDK cannot observe calls made through that client.

With read access restored, or with both source trees attached, I can answer all five points with file and method citations.