# Security Boundaries

1. **Framework Boundary:** Adapters normalize raw framework tool calls into `ActionEnvelope`; no adapter holds direct access to `SubprocessWorkerLauncher` or `ToolRegistry`.
2. **Gateway Boundary:** `CanonicalActionGateway` fails closed on `IdentityError`, `AuthorizationDeniedError`, `ApprovalRequiredError`, and `ApprovalIntegrityError` before dispatch.
3. **Registry Boundary:** `ToolRegistry.seal()` permanently blocks post-initialization handler registration/replacement via public APIs.
4. **Subprocess Boundary:** `SubprocessWorkerLauncher` transmits a 32-byte per-launch secret via an anonymous OS pipe and signs requests with HMAC-SHA256, nonce, and TTL. Inside `subprocess_worker.py`, filesystem paths are confined to `workspace_root` and HTTP destinations are restricted to `allowed_http_hosts` / `allowed_http_ports` with redirects disabled.
