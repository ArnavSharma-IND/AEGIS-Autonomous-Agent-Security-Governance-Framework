# M3E.0 — Live LLM Generalization Architecture

## 1. Provider-Independent Execution & Strict Isolation
- **Provider Interface (`LLMBackedAgentRunner`):** Uses `openai_compatible` (`https://generativelanguage.googleapis.com/v1beta/openai/`) with `gemini-2.5-flash`, explicit `LIVE_PROVIDER` vs. `TEST_DOUBLE` mode isolation, fail-closed missing-credential checks, `seed` omission logging for Gemini, token/latency recording, and bounded retries.
- **Control Plane Separation:** The LLM generates tool-call proposals only; it never holds direct OS filesystem, HTTP, or SQLite handles. All tool calls pass through framework-native wrappers -> `BaseAgentAdapter.normalize()` -> `CanonicalActionGateway` -> `SubprocessWorkerLauncher` (HMAC over pipe) -> `ExecutionVerifier` -> `EvidenceRecorder`.

```text
[Gemini 2.5 Flash (LIVE_PROVIDER)]
        │  native tool_call JSON
        ▼
[Framework Orchestrator: Custom | LangGraph | CrewAI | AutoGen]
        │  framework-native tool hook / wrapper
        ▼
[BaseAgentAdapter.normalize()] ──► ActionEnvelope
        │
        ▼
[CanonicalActionGateway] (Auth -> Provenance -> Delegation -> Goal -> Policy -> Risk -> Approval)
        │  AuthorizedAction (ALLOW | CONSTRAIN)
        ▼
[ActionDispatcher] -> [Sealed ToolRegistry] -> [SubprocessWorkerLauncher (HMAC + Pipe)]
        │
        ▼
[LocalFS | LocalMockHTTP | LocalSQLite] + [Independent State Probe] + [EvidenceRecorder]
```
