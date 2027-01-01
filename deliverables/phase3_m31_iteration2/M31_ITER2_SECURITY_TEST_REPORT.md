# M3.1 Iteration 2 — Security Test Report

File: `tests/integration/test_m31_authority_service.py`

Verified scenarios:
- Normal first use succeeds; second use rejected (replay protection).
- Raw IPC request sending `"consume_if_single_use": false` is rejected.
- 8 concurrent workers racing to consume one single-use context: exactly 1 succeeds, 7 denied.
- Replay and revocation persist across real OS subprocess restart.
- Admin issuer (`can_revoke_any=True`) can revoke contexts and goals.
- Restricted issuer (`can_revoke_any=False`) is rejected on both `revoke` and `revoke_goal`.
- Invalid issuer credential on `revoke` is rejected.
- Verifier IPC token cannot invoke `issue`, `revoke`, or `revoke_goal`.
- Corrupt SQLite database fails closed.
