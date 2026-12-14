`SocAgent.converse` now uses a standalone chat prompt. `Prompts.ANSWER` remains unchanged for GUI and CLI `ask`.

- **L05 and L06:** The prompt tells the agent to explain its read-only limits, never claim it performed an action, and offer relevant help such as showing case evidence or summarizing events involving the IP. It includes the CLI command an analyst can use to close a case as a false positive.
- **L07:** The prompt requires `lookup_ioc` before answering reputation questions, even for indicators absent from imported data. If the requested provider’s score is missing or the lookup fails, the agent must say it’s unavailable.

I kept the fix at the prompt layer. The existing read-only tools already prevent the requested state changes, and a keyword filter could misclassify legitimate questions about actions or case status.

The full `C:\tools\maven\bin\mvn.cmd -q test` run passed, including new `MockLlmClient` tests that verify the chat rules and the exact original ask prompt. Live KUMA behavior remains unverified. No commit was made.