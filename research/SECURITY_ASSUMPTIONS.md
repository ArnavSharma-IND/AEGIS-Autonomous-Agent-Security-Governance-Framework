# AEGIS — Security Assumptions

1. **Gateway Non-Bypassability within Managed Runtime:** All supported tools are registered exclusively inside AEGIS's `ToolRegistry` and invoked only via the `CanonicalActionGateway`. Unmanaged direct OS calls outside the runtime are out of scope.
2. **Trusted Configuration & Policy Integrity:** Policy YAML files and `.env` configurations are managed by trusted operators and protected by host filesystem permissions.
3. **Adapter Honesty / Isolation:** Adapters are assumed not to be maliciously modified at runtime, though they are treated as untrusted to make authorization decisions (they only normalize and forward).
4. **Principal Authentication Upstream:** Phase 1 assumes `principal_id` and `agent_id` claims are supplied by a trusted session/orchestrator context; cryptographic token verification (e.g., JWT/VC) is deferred to future identity hardening.
5. **SQLite Audit Limitations:** A standard SQLite append-only table provides structured forensic traceability for development and experiments, **not** cryptographic tamper-proofing against a privileged host attacker.
