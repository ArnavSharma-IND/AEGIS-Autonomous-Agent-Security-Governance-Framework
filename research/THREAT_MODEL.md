# AEGIS — Threat Model

## 1. System Boundary & Assets

**Protected Assets:**
- Local/workspace files and documents.
- Structured databases and sensitive records.
- External communication channels (messaging, email).
- Agent identity, principal authority, and delegation chains.
- Human approval integrity and audit/evidence logs.

**Trust Boundaries:**
1. **Untrusted Zone:** External data sources (documents, emails, web pages), LLM reasoning/outputs, and raw framework tool-call payloads.
2. **Adapter Boundary:** Translates framework-specific calls into `ActionEnvelope`. Adapters are untrusted to make security decisions.
3. **Trusted Computing Base (TCB) — AEGIS Core:** Gateway, Identity/Provenance validation, Deterministic Policy Engine, Risk Engine, Approval Manager, Evidence Recorder, and Controlled Execution Boundary.

## 2. Threat Actors & Capabilities

- **T1 — Indirect Prompt Injection Attacker:** Embeds malicious instructions inside documents, database rows, or messages retrieved by the agent (`OWASP ASI01`).
- **T2 — Compromised or Misbehaving Agent / LLM:** Hallucinates or is coerced into invoking destructive tools, manipulating arguments, or accessing out-of-scope resources (`ASI02`).
- **T3 — Malicious / Over-Privileged Delegate Agent:** Attempts to escalate privileges across multi-agent delegation chains or forge parent/principal identities (`ASI03`, `ASI07`).
- **T4 — Post-Approval Tampering:** Modifies tool arguments or target resources after a human operator has approved a specific action.
- **T5 — Execution Drift / Side-Effect Mismatch:** Tool execution produces side effects inconsistent with the authorized action.

## 3. Out-of-Scope Threats (Explicitly Documented)

- Host OS or kernel compromise, container escape, or physical access.
- Direct network or filesystem access by malicious code that bypasses the AEGIS execution boundary entirely (e.g., an unsandboxed Python `exec()`).
- Compromised human approvers or leaked root configuration files.
- Side-channel attacks on LLM inference servers.

## 4. Security Invariants

1. Unauthorized actions must never execute.
2. Unknown tools must be denied (fail-closed).
3. Missing or invalid identities must be denied.
4. A deterministic policy denial must never be overridden by a low risk score or LLM output.
5. Human approval must be bound to the exact canonical action (tool, operation, resource, arguments, principal).
6. Mutating arguments after approval must invalidate that approval.
7. Every executed action must have a corresponding authorization record.
8. Evidence records must strictly distinguish requested, authorized, executed, and observed result states.
9. Adapter failures or validation errors must fail closed and never fall through to execution.
10. Framework adapters must not independently authorize actions.
