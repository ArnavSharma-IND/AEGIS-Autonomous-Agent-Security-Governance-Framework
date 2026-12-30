# M3.1 — Limitations Register

1. **No TLS/mTLS or OS peer-UID auth on loopback IPC:** Loopback TCP relies on bearer IPC tokens (`issuer_ipc_token`, `verifier_ipc_token`). Production multi-user hosts should use mTLS or Unix domain sockets with strict permissions.
2. **Environment-variable key provisioning only:** Dev/test keys are passed via `AEGIS_AUTHORITY_SIGNING_KEY_HEX` or generated via `secrets.token_bytes(32)`. Not KMS-grade key management.
3. **Issuer registration is startup/in-memory:** Registered issuer tokens are not yet persisted in SQLite.
4. **Single-writer SQLite lock:** High-concurrency multi-host deployments require a client-server database (e.g., PostgreSQL).
5. **No OS/container sandbox yet:** Deferred to M3.2.
