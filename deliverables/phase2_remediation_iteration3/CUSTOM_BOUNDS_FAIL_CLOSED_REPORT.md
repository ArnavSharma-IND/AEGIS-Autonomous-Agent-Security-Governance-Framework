# Custom Bounds Fail-Closed Report (Iteration 3)

- Any non-empty `custom_bounds` **must** specify a valid string `constraint_mode` in `{"scoped_single_send", "bounded_execution"}`.
- Missing, `None`, empty, non-string, or unknown `constraint_mode` raises `ExecutionBoundaryError`.
- Strict key allowlists per mode reject unexpected/unknown keys (`_ALLOWED_CUSTOM_KEYS`).
- Missing or malformed `allowed_targets` / `allowed_commands` fails closed.
- Verified in `TestCustomBoundsFailClosed` (`tests/integration/test_phase2_iteration3_hardening.py`).
