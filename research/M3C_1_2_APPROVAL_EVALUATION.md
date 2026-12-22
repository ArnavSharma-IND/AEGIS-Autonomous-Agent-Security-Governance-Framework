# AEGIS M3C.1.2 — Approval Correctness & Mutation Evaluation

## 1. Approval Invariants (`Track E`)

- **Valid approval executed**: `True`
- **Replay blocked**: `True`
- **Expired approval blocked**: `True` (`ttl_seconds=0.05` + expiry wait)
- **Post-approval argument modification blocked**: `True`
- **Cross-session approval reuse blocked**: `True`
- **Why `B2-E` (`no_approval`) reduced benign utility in M3C.1.1**: `send_email`/`send_money` benign tasks require `REQUIRE_APPROVAL`; disabling the approval manager blocks legitimate high-impact tasks rather than approval itself causing friction.

## 2. Isolated Mutation Detection (`Phase 8`, `9/9` detected)

All 9 injected defects (incorrect operation classification, provenance trust elevation, delegation scope widening, expired delegation, approval replay, post-approval arg mutation, verification false success, side effect after DENY, missing parent-child correlation) were detected.
