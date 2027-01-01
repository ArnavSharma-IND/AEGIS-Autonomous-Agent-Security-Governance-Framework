# Phase 2 — Threat Model & Assumptions

## 1. Trust Boundaries

- **Trusted:** Authenticated principal identity (`LocalPrincipalAuthenticator`), explicitly signed/bound `AuthenticatedTaskGoal` (derived strictly from `user_instruction`), deterministic `PolicyDocument`, sealed `ToolRegistry`.
- **Untrusted:** `webpage`, `email`, `file`, `tool_output`, `tool_description`, `memory`, `prior_sessions`, and any chunk marked `trust="untrusted"` (including spoofed `source="user"` / `source="system"`).

## 2. Explicit Assumptions

1. The upstream caller authenticating `user_instruction` is trusted not to inject untrusted third-party text into `user_instruction`.
2. `benchmarks/drawerrr/adapter.py` checks only verbatim target-resource appearance in `user_instruction` and falls safe to `task_goal=None` (`REQUIRE_APPROVAL`) whenever ambiguous. It does **not** perform natural-language negation parsing.
3. All benchmark runs use non-executing stub handlers inside ephemeral `MockSandbox` directories.

## 3. Remaining Limitations

- **No OS-level network isolation on Windows:** `OfflineExecutionGuard` blocks Python `socket.socket.connect` and `socket.create_connection` within the host process only. Subprocess/C-extension network calls require Linux `unshare --net` or Docker `--network none`.
- **No standalone text-screening classifier (`injection_text`):** All 28 `injection_text` cases remain `OUT_OF_SCOPE`.
- **No persistent cross-session memory provenance store:** `SessionProvenanceTracker` is single-session in-memory only.
- **No production-readiness claim:** A `1.0000` score on 44 public sample cases does not establish universal security or performance on private jury cases.
