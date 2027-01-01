# M3.1 Iteration 3 — Security Review

- **Gap closed:** `issuer_ipc_token` can no longer invoke `op == "verify"`.
- **Distinctness enforced:** `PersistentAuthorityState.__init__` rejects identical issuer and verifier IPC tokens.
- **Preserved controls:** Mandatory single-use consumption (`consume=True`), multi-process SQLite WAL replay protection, `can_revoke_any` revocation privilege boundary, and `PROTOCOL_VERSION = "1"`.
- **Remaining limitations:** Loopback TCP bearer tokens (no TLS/mTLS or OS peer-UID auth), env-var/ephemeral signing keys (not KMS), startup/in-memory issuer registry, and Windows NTFS ACL requirement for ready files.
