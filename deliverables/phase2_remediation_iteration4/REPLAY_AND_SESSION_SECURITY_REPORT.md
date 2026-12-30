# Replay & Session Security Report

- Every `TrustedAuthorizationContext` carries unique `context_id` and `goal_id`, UTC `issued_at`/`expires_at`, `principal_id`, `session_id`, and `single_use`.
- `TrustedAuthorizationAuthority` enforces:
  1. `principal_id` & `session_id` match against authenticated principal/session.
  2. Time window (`issued_at <= now < expires_at`).
  3. Revocation via `revoke(context_id)` and `revoke_goal(goal_id)`.
  4. Thread-safe single-use consumption tracking (`_consumed_context_ids`).
- Limitation: Revocation and consumption sets are in-memory per authority instance; multi-process deployments require a shared persistent store.
