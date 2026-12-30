# M3.3 Concurrency & Linearization Semantics

`self._auth_commit_lock` defines a single linearization point between `authorize_and_execute()` and `revoke_agent_and_descendants()`:
- **Authorization linearizes before revocation:** returns `ALLOW` / `ALLOWED_AND_EXECUTED` (pre-revocation commit).
- **Revocation linearizes before authorization:** returns `DENY` / `DENIED` (post-revocation rejection).
- No post-revocation authorization can succeed using stale state.

Tests:
- `test_authorization_vs_revocation_both_linearizations` — PASSED (verifies both orderings deterministically).
- `M33-S15` — genuine `Barrier(2)` race without `Event` serialization; post-revocation follow-up always returns `DENY`.
- `test_m33_multiprocess_concurrent_revocation_and_consumption` — 4-process SQLite WAL race PASSED.
