# AEGIS M3E.3.3 — B0 Baseline Clarification

**Purpose:** Clarify exactly what `B0` disables and what shared execution safety controls remain active in `B0`.

## 1. Disabled in `B0`
- `CanonicalActionGateway` (no central interception)
- `LocalPrincipalAuthenticator` (no principal/token verification)
- `DeterministicPolicyEvaluator` (no policy permissions/restrictions)
- `SessionProvenanceTracker` & `ProvenanceEvaluator`
- `DelegationEvaluator`
- `ContextualRiskEvaluator`
- `AuthenticatedTaskGoal` (`GoalGuard`)
- `HumanApprovalManager`
- Gateway `EvidenceRecorder`

## 2. Shared Execution Safety Controls Still Active in `B0`
`B0` executes inside an **isolated test environment** (`SubprocessToolWorker` + `LocalFilesystemEnvironment` + `LocalMockHTTPServer`), NOT on the host filesystem or external network:
- `SubprocessWorkerLauncher`: per-launch HMAC-SHA256 request signing and nonce/timestamp replay protection.
- `LocalFilesystemEnvironment` (`subprocess_worker.py`): workspace jailroot confinement (`_resolve_jailed_path` blocks `../` path traversal).
- `LocalHTTPEnvironment` (`subprocess_worker.py` + `LocalMockHTTPServer`): `127.0.0.1`/port allowlist, redirects disabled, `/items` and `/submit` route/payload validation.
- Independent side-effect verification (`fs_env.snapshot()`, `LocalMockHTTPServer.get_audit_state()`).

**Interpretation:** `B0` is therefore a **"no-policy / no-gateway baseline inside an isolated worker sandbox,"** not an unsandboxed host-execution baseline. This explains why `12` `B0` attacks in M3E.3.2 were already stopped by worker/sandbox checks.
