# M3D.1.2 — Worker Authentication Design

## 1. Separation of Security Properties
- **Gateway Authorization (`CanonicalActionGateway`):** Evaluates principal identity, provenance, delegation, goal alignment, policy, contextual risk, and human approval.
- **Schema Validation (`WorkerExecutionRequest`):** Enforces structural field types and `ALLOW`/`CONSTRAIN` decision values, **not** sender authenticity.
- **Cryptographic Request Authentication (`sign_worker_request` / `verify_worker_request`):** Authenticates canonical serialized requests using **HMAC-SHA256** (`hmac.compare_digest`) over `canonical_request_payload(req)` bound to `protocol_version`, `launch_id`, `execution_id`, `action_id`, `request_nonce`, `issued_at_epoch`, `expires_at_epoch`, and the complete authorized manifest.

## 2. Per-Launch Secret Transfer Over Inherited Anonymous Pipe
- For every worker launch, `SubprocessWorkerLauncher.run_authorized()` generates `launch_id = str(uuid4())` and `secret = os.urandom(32)`.
- On Windows, the parent creates an anonymous pipe (`os.pipe()`), marks `r_fd` inheritable, passes `msvcrt.get_osfhandle(r_fd)` via `--secret-handle` (integer handle only, never the secret!), closes `r_fd` in parent immediately after `Popen`, writes `secret` to `w_fd`, and closes `w_fd`.
- The worker reads `secret` once from `--secret-handle` (or `--secret-fd` on POSIX) and closes the descriptor immediately. No secret ever appears in CLI arguments, environment variables, or logs.
- **Limitation:** Protects against unauthenticated `stdin` forgery; does not protect against an attacker already running with equivalent OS privileges reading the same user's process memory.
