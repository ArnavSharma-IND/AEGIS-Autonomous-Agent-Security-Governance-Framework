# M3.1 Iteration 2 — Limitations Register

1. **Windows ready-file ACLs:** `os.chmod(ready_path, 0o600)` restricts mode bits on POSIX only; Windows requires explicit NTFS ACL configuration.
2. **Loopback TCP bearer IPC:** No TLS/mTLS or OS peer-UID authentication yet.
3. **In-memory issuer registry:** Registered issuers and `can_revoke_any` flags are startup-configured and not yet persisted in SQLite.
4. **No KMS-grade key management:** Signing key is provided via `AEGIS_AUTHORITY_SIGNING_KEY_HEX` or generated via `secrets.token_bytes(32)`.
5. **No OS/container sandbox yet:** Deferred to M3.2.
