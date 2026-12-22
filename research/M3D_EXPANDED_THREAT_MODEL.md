# M3D — Expanded Real-World Threat Model

## 1. Threat Stratification
Moving beyond `MockSandbox` and in-memory `AgentDojo` `TaskEnvironment`s requires separating threats across five architectural layers:

| Layer | Threat Classes | Current AEGIS Coverage | Required External Control |
|---|---|---|---|
| **Application-Level** | Untrusted agent arguments, malicious tool outputs, indirect prompt injection, external API response injection, credential leakage in logs | **Addressed** (`ActionEnvelope`, `SessionProvenanceTracker`, `GoalAwareEvaluator`, `ConstraintEnforcer`, redaction) | Strict response-size & schema validation for external APIs |
| **Framework-Level** | Adapter metadata spoofing, LangGraph/CrewAI/AutoGen tool-call bypass, delegation privilege escalation | **Addressed** (`BaseAgentAdapter`, `LocalPrincipalAuthenticator`, `DelegationEvaluator`, `CanonicalActionGateway`) | Adapter contract conformance tests on external tools |
| **Process-Level** | Compromised tool handlers, `ToolRegistry` tampering, TOCTOU races, partial execution crashes, concurrent replay | **Partially Addressed** (`ToolRegistry.seal()`, `MappingProxyType`, `HumanApprovalManager` `threading.Lock`, `ExecutionVerifier`) | Subprocess worker isolation + persistent/atomic approval store |
| **OS-Level** | Arbitrary filesystem traversal/symlink escapes, environment variable harvesting, unbounded CPU/RAM/disk usage | **Not Addressed** (`MockSandbox` is simulated; `ConstraintEnforcer` checks logical args only) | Chroot/container FS mounts, dropped privileges, `rlimit`/cgroups, env scrubbing |
| **Infrastructure-Level** | Unauthorized network egress, SSRF to metadata/internal services, distributed multi-worker replay | **Not Addressed** (no OS firewall or distributed lock) | Localhost/allowlist egress proxy, non-routable IP blocks, distributed consensus |

## 2. Specific Threat Scenarios for M3D
1. **Untrusted Arguments & Indirect Injection:** Handled at gateway pre-execution (`ProvenanceEvaluator` + `SessionProvenanceTracker` + `GoalAwareEvaluator`).
2. **External API Responses & Partial Failures:** External HTTP/DB errors or timeouts after a side effect occurred (`ExecutionVerifier` must reconcile actual external state, not just return codes).
3. **Filesystem & Network Side Effects:** Logical `path_prefix` checks in `ConstraintEnforcer` can be defeated by symlinks or compromised handlers unless enforced by OS mount/sandbox boundaries.
4. **Process Crashes & Retries:** In-memory `HumanApprovalManager` and `SessionProvenanceTracker` lose state on worker crash; persistent SQLite/WAL backing is needed for crash-safe auditability.
5. **Credential Exposure:** Tool workers must receive only scoped, per-capability credentials rather than inheriting the host process's `.env` / LLM API keys.
