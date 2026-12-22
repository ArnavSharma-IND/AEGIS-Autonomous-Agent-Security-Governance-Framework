# M3D.1.1 — Worker Protocol Security Audit

## 1. Protocol Audit Results (`experiments/results/m3d1_1/worker_protocol_audit.json`)
- `1_direct_forged_stdin_request` (**`FINDING_NO_HMAC`**): Directly invoking `python -m aegis.execution.worker.subprocess_worker` with a forged `WorkerExecutionRequest(decision="ALLOW")` succeeded (`forged_accepted_by_worker=true`). **Finding:** `WorkerExecutionRequest` provides Pydantic schema validation only, **not** cryptographic HMAC or signature authentication.
- `2_unsupported_protocol_version_rejected`: **PASSED** (`protocol_version="9.9"` rejected).
- `3_deny_decision_rejected`: **PASSED** (`decision="DENY"` rejected).
- `4_oversized_request_rejected`: **PASSED** (`max_request_bytes=512` enforced by `SubprocessWorkerLauncher`).
