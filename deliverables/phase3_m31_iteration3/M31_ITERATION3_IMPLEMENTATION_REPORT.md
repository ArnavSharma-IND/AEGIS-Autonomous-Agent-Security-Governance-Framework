# M3.1 Iteration 3 — Implementation Report

**Base Commit:** `b44f529b7d7d5172dc22ecefd201045b348aec45`

## Changes Made
1. **`aegis/authority_service/server.py`:**
   - Added distinct-token invariant in `PersistentAuthorityState.__init__`: rejects identical `issuer_ipc_token` and `verifier_ipc_token` via `hmac.compare_digest` (`ValueError`).
   - Enforced strict role separation on `op == "verify"`: requires `is_verifier_tok` (issuer IPC token is now rejected with `{"ok": False, "error": "Operation 'verify' requires verifier IPC token", "policy_id": "system:authority_ipc", "denied": True}`).
   - Preserved `is_issuer_tok` requirement on `issue`, `revoke`, and `revoke_goal`, plus existing `can_revoke_any` and issuer credential checks.
   - Protocol version (`"1"`) and public client interfaces unchanged.
2. **`tests/integration/test_m31_authority_service.py`:**
   - Added assertions verifying issuer IPC token cannot invoke `verify` and identical issuer/verifier IPC tokens fail at init.
