# M3D.1 — SubprocessToolWorker Design & Isolation Controls

## 1. Architecture (`aegis/execution/worker/`)
- **`worker_protocol.py` (`WORKER_PROTOCOL_VERSION = "1.0"`):** Immutable `WorkerExecutionRequest` rejecting non-`ALLOW`/`CONSTRAIN` decisions and excluding `auth_token` or host secrets.
- **`worker_result.py`:** Strict `WorkerExecutionResponse` (`COMPLETED`, `DENIED`, `FAILED`, `TIMEOUT`, `CRASHED`) preserving `execution_id`, `authorization_id`, and `action_id`.
- **`worker_config.py`:** `WorkerConfig` defining `workspace_root`, `allowed_env_vars`, `allowed_http_hosts`, `allowed_http_ports`, `timeout_seconds`, `max_request_bytes`, `max_response_bytes`, `max_stderr_bytes`, and `max_write_bytes`.
- **`worker_launcher.py` (`SubprocessWorkerLauncher`):** Scrubs parent `os.environ` to `allowed_env_vars`, enforces payload size bounds and wall-clock timeouts (`WorkerTimeoutError`), catches non-zero exit codes (`WorkerCrashError`) and malformed JSON (`WorkerProtocolError`).
- **`subprocess_worker.py`:** Executes in a child Python process (`python -m aegis.execution.worker.subprocess_worker`) without inheriting parent Python objects or authorization authority.

## 2. Security Boundaries & Honest Limitations
- A separate OS subprocess isolates crashes, timeouts, and environment secrets (`env_probe` confirmed `OPENAI_API_KEY` and dummy host secrets are absent).
- However, a Python subprocess running under the same OS user is **not** a full OS sandbox/container against arbitrary malicious native code; OS-level network firewalls or containers are required for kernel-enforced egress isolation.
