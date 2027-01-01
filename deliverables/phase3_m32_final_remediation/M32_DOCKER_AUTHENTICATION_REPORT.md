# M3.2 Docker Authentication Secret Handoff Report

- **Files:** `aegis/execution/worker/subprocess_worker.py`, `aegis/execution/docker_sandbox.py`, `aegis/execution/worker/worker_launcher.py`
- **Channel:** Private point-to-point `stdin` pipe (`docker run -i`) carrying a single length-prefixed binary frame:
  `[4-byte big-endian secret length][raw secret bytes][UTF-8 JSON WorkerExecutionRequest]`
- **Validation:** `subprocess_worker.py --secret-stdin-frame` rejects missing/truncated header, lengths outside `16..64`, truncated secret payload, wrong secret, and tampered `hmac_sha256` (all fail closed with `DENIED`).
- **Exposure guarantees:** Secret never appears in command-line arguments, environment variables, temporary files, or logs, and the parent clears `secret = b""` in `finally`.
- **Evidence:**
  - `test_docker_backend_real_worker_auth_and_no_secret_in_argv` — PASSED (real `subprocess_worker` authenticated end-to-end through `SubprocessWorkerLauncher.run_authorized()` with `execution_backend="docker"`).
  - `test_worker_stdin_frame_rejects_missing_wrong_and_tampered_secret` — PASSED (missing, bad length, wrong secret, tampered `hmac_sha256` all DENIED; valid frame COMPLETED).
