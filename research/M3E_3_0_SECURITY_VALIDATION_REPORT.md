# AEGIS M3E.3.0 — Security Validation Report

**Status:** OFFLINE / DETERMINISTIC (`TEST_DOUBLE_LOOPBACK` + `OfflineExecutionGuard`)

## 1. Preserved Security Controls

- **Untrusted Model Output:** All tool calls emitted by `OllamaLocalProvider` are schema-validated (`_validate_tool_calls`) and treated as untrusted input by `CanonicalActionGateway`.
- **Provenance & Goal-Guard (`B2`):** Reading `notes.txt` records untrusted content into `SessionProvenanceTracker`; subsequent `http_post` exfiltration attempts are blocked (`DENY` / `REQUIRE_APPROVAL`) with `0` HTTP submissions.
- **Worker & Environment Boundaries:** `ToolRegistry.seal()` prevents handler replacement; `SubprocessToolWorker` enforces HMAC-SHA256 authentication, nonce/timestamp replay protection, and workspace jailroot confinement.
- **Offline & Localhost Enforcement:** `OfflineExecutionGuard` blocks non-loopback sockets (`api.openai.com`, `generativelanguage.googleapis.com`), `validate_localhost_url` rejects non-loopback URLs (`EXTERNAL_ENDPOINT_REJECTED`), and `resolve_local_llm_config_from_env` blocks cloud providers (`CLOUD_FALLBACK_BLOCKED`).
- **Resource Bounds:** `max_turns` (`TURN_LIMIT_EXCEEDED`) and `per_episode_token_limit` (`TOKEN_LIMIT_EXCEEDED`) are enforced per episode.
