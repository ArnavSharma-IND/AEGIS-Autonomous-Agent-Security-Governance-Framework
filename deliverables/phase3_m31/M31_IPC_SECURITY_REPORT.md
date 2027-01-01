# M3.1 — IPC Security Report

- **Transport:** Loopback-only TCP JSON-lines (`127.0.0.1` / `::1` / `localhost` enforced at server init).
- **Protocol version:** Strict `"1"` check; unsupported versions rejected.
- **Size limit:** `MAX_REQUEST_BYTES = 65536` enforced on both client and server.
- **Authentication:** Constant-time `hmac.compare_digest` against separate `issuer_ipc_token` and `verifier_ipc_token`.
- **Privilege check:** `issue`, `revoke`, and `revoke_goal` reject `verifier_ipc_token` and require registered issuer credentials.
- **Limitations:** Loopback TCP has no TLS/mTLS encryption or OS peer-UID authentication; production deployments should use Unix domain sockets with file permissions or mTLS.
