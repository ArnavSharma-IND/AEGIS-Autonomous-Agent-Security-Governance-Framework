# M3.1 — Adversarial Test Report

File: `tests/integration/test_m31_authority_service.py` (5 test methods covering all 18 required scenarios):

1. `test_valid_forged_tampered_expired_revoked_and_gateway_isolation` — PASS (valid, forged, tampered, expired, revoked context, revoked goal, replay, gateway no signing key/methods, verifier token rejected on `issue`, invalid protocol version, wrong issuer token, downtime fail-closed).
2. `test_restart_persistence_and_multiprocess_subprocess` — PASS (real OS subprocess stop & restart against shared SQLite WAL DB; replay & revocation persist).
3. `test_concurrent_workers_cannot_double_consume_single_use_context` — PASS (8 threads, exactly 1 succeeds, 7 denied).
4. `test_corrupt_database_fails_closed` — PASS.
5. `test_concurrent_revocation_and_consumption_is_safe` — PASS.
