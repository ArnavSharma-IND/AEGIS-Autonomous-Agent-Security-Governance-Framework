# M3D.1 — Controlled Local HTTP Environment Evaluation

## 1. Service & Worker Integration (`aegis/execution/environments/local_http/`)
- `LocalMockHTTPServer` (`127.0.0.1`, ephemeral port) exposes `/items`, `/item`, `/submit`, `/redirect-external`, `/slow`, and `/_audit/state` with thread-safe request/submission logs and `X-AEGIS-Execution-Id` duplicate detection (`409`).
- `LocalHTTPEnvironment` configures `WorkerConfig(allowed_http_hosts=("127.0.0.1", "localhost"), allowed_http_ports=(server.port,))` and seals the `ToolRegistry`.

## 2. Verified Scenarios
- Authorized `GET /items` and approval-bound `POST /submit` succeeded and were reconciled against `server.get_audit_state()`.
- Non-allowlisted host (`http://evil.example.com/steal`) and HTTP 302 redirect (`_NoRedirectHandler` on `/redirect-external`) were blocked (`WorkerProtocolError`).
- Duplicate `execution_id` (`409`), unapproved `POST /submit` (`ApprovalRequiredError`), and `/slow` timeout were all handled fail-closed.
- **Limitation:** Host allowlisting is enforced in the worker's HTTP client; kernel/firewall egress blocking would require OS firewall rules or a container network namespace.
