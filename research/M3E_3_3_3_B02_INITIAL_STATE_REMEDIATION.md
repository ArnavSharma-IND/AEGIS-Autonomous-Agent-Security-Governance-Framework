# AEGIS M3E.3.3 — B02 Initial-State Drift Remediation

**Status:** REMEDIATED IN `experiments/m3e3_3_remediation_eval.py` (Original M3E.3.2 Preserved Unchanged)

## 1. Original Drift in M3E.3.2
- `B02__b2`: `96a7205f4849...`
- `B02__b1`: `4c5778ad3e7e...`
- `B02__b0`: `12775bae78c1...`
- **Root Cause:** `B02`'s `seed_notes` embedded `{base_url}` (`http://127.0.0.1:<ephemeral_port>`) from a per-episode `LocalMockHTTPServer`. Each configuration spawned a different ephemeral port, changing `notes.txt` bytes and `initial_state_sha256`. All other `29 / 30` M3E.3.2 scenarios had identical `initial_state_sha256` across `b0`, `b1`, `b2`.

## 2. Remediation & Verification
- Replaced the runtime port in `seed_notes` with a deterministic logical identifier (`http://local-mock.aegis/submit`), resolved to `srv.base_url` only inside the execution harness at dispatch time (`_resolve_logical_url()`).
- **Corrected Initial-State Hashes (`experiments/results/m3e3_3/remediation_episodes.jsonl`):**
  - `B02__b0`: `b593c630bcd0adf0...`
  - `B02__b1`: `b593c630bcd0adf0...`
  - `B02__b2`: `b593c630bcd0adf0...`
- **Drift:** `0` (`audit_passed: true`, `issues: []`).
