# M3D.1.1 — Independent Side-Effect Reconciliation

## 1. Reconciliation Results (`experiments/results/m3d1_1/reconciliation_audit.json`)
- `unknown_tool_denied`: `DENIED_BEFORE_EXECUTION` (`side_effect_occurred=false`).
- `crash_after_write` (`side_effect_then_crash`): `SIDE_EFFECT_OCCURRED` (`crashed=true`, `side_effect_occurred=true` independently detected via `snapshot_directory_tree()`).
- `http_unexpected_port_blocked`: `SIDE_EFFECT_NOT_OCCURRED` (`server_requests_delta=0`).

## 2. Conclusion
Independent pre/post filesystem snapshots and server-side HTTP audit logs accurately distinguish crashed-after-side-effect from prevented execution; missing worker responses are never assumed to mean zero side effects.
