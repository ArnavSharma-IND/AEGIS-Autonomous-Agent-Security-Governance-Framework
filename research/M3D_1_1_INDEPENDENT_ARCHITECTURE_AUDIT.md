# M3D.1.1 — Independent Architecture Audit

## 1. Execution Call Path
`ActionEnvelope` -> `CanonicalActionGateway._authorize()` -> `AuthorizedAction` -> `ActionDispatcher.dispatch()` -> sealed `ToolRegistry._validate_authorized()` -> `ConstraintEnforcer.enforce_pre_execution()` -> `SubprocessWorkerLauncher.run_authorized()` -> `subprocess.run([sys.executable, "-m", "aegis.execution.worker.subprocess_worker"])` -> `ExecutionVerifier.verify()` -> `EvidenceRecorder`.

## 2. Entry-Point & Bypass Findings
- **Supported Gateway Path:** No bypass exists through `CanonicalActionGateway`, `ActionDispatcher`, or sealed `ToolRegistry`.
- **Direct Worker Entry Point:** `SubprocessWorkerLauncher.run_authorized()` rejects non-`AuthorizedAction` and non-`ALLOW`/`CONSTRAIN` decisions, **but** direct `stdin` invocation of `python -m aegis.execution.worker.subprocess_worker` trusts any schema-valid `WorkerExecutionRequest` JSON (no cryptographic HMAC/signature). This assumes only the trusted parent process can spawn and feed `stdin` to the worker.
