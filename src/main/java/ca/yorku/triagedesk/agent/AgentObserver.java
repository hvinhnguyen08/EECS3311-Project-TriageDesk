package ca.yorku.triagedesk.agent;

import java.time.Instant;
import java.util.List;

/** Observes completed operations. A null reply indicates a failed model call. */
public interface AgentObserver {
    AgentObserver NONE = new AgentObserver() {};

    default void onModelCall(Instant started, List<ChatMessage> messages, LlmReply reply) {}

    default void onToolCall(Instant started, ToolCall call, String result, boolean error) {}
}
