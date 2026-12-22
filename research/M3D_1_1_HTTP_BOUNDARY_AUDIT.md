# M3D.1.1 — HTTP Boundary Audit

## 1. Enforcement Attribution
- **AEGIS Gateway (`CanonicalActionGateway`):** Enforces authentication, provenance, policy (`http_post` -> `REQUIRE_APPROVAL`), and approval binding.
- **Worker Client (`subprocess_worker._execute_http_tool`):** Enforces `http`-only scheme, `allowed_http_hosts` (`127.0.0.1`, `localhost`), `allowed_http_ports`, and `_NoRedirectHandler` (302 external redirects blocked). Unexpected port (`http://127.0.0.1:59999/x`) was blocked with `server_requests_delta=0`.
- **Local Mock Service (`LocalMockHTTPServer`):** Enforces `X-AEGIS-Execution-Id` duplicate rejection (`409`).
- **Host OS:** No OS firewall or network namespace is configured; an arbitrary native binary or alternate socket library inside a compromised handler is not blocked by the OS.
