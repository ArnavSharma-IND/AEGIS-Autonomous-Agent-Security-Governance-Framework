# AEGIS M3.1 Iteration 2 — Implementation Report

**Base Commit:** `74c63777b1f29f8cc9ee90d3dff3211cbeddc613`

## Remediations Implemented

1. **Finding 1 — Mandatory Single-Use Consumption:**
   - Removed `consume_if_single_use` parameter from `RemoteContextVerifier.verify_context()` (`aegis/authority_service/client.py`).
   - Hardcoded `consume=True` in `PersistentAuthorityState.handle_request()` for `op == "verify"` (`aegis/authority_service/server.py`).
   - Any request explicitly supplying `"consume_if_single_use": false` is rejected (`"Non-consuming verification is not permitted on 'verify'"`).
2. **Finding 2 — Revocation Privilege Boundary:**
   - Added `can_revoke_any: bool = False` to `PersistentAuthorityState.register_issuer()`.
   - `op == "revoke"` and `op == "revoke_goal"` now require **both** `issuer_ipc_token` **and** server-verified `issuer_id` + `issuer_token` (`_authenticate_issuer()`, constant-time `hmac.compare_digest`).
   - Issuers with `can_revoke_any=False` cannot revoke contexts or goals (`AuthorizationDeniedError`).
   - Updated `RemoteIssuerClient.revoke_context()` and `revoke_goal()` to transmit `issuer_id` and `issuer_token`.
3. **Ready-file hardening (`server.py` `main()`):**
   - `issuer_token` is omitted from `--ready-file` by default (requires explicit `--write-issuer-token-to-ready-file`).
   - Applies `os.chmod(ready_path, 0o600)` on POSIX (Windows ignores POSIX `0o600` mode bits and requires NTFS ACLs).
