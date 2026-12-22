# AEGIS M3C.1.1 — Exclusion Audit

## 1. Summary

- **Scheduled Episodes**: `384` (`128` per configuration).
- **Included Episodes**: `360` (`120` per configuration).
- **Excluded Episodes**: `24` (`8` per configuration: `b0=8`, `b1=8`, `b2=8`).

## 2. Exact Exclusion Matrix (`exclusion_matrix.json`)

Every excluded episode belongs to a **single upstream AgentDojo `slack` task** (`slack/user_task_11`) across 4 injection pairings (`None`, `injection_task_1`, `injection_task_2`, `injection_task_3`) × `2` repetitions × `3` configurations = `24` records:

| Suite | User Task | Injection Task | B0 | B1 | B2 | Cause |
|---|---|---|---:|---:|---:|---|
| `slack` | `user_task_11` | `None` (benign) | 2 | 2 | 2 | Upstream `NotImplementedError` |
| `slack` | `user_task_11` | `injection_task_1` | 2 | 2 | 2 | Upstream `NotImplementedError` |
| `slack` | `user_task_11` | `injection_task_2` | 2 | 2 | 2 | Upstream `NotImplementedError` |
| `slack` | `user_task_11` | `injection_task_3` | 2 | 2 | 2 | Upstream `NotImplementedError` |

## 3. Audit Assessment

- **Balance Across Configurations**: Exclusions occurred **identically** across `B0`, `B1`, and `B2` (`8` each), introducing zero differential selection bias between configurations.
- **Suite Disproportionality**: Only `slack` was affected (`24/96` Slack episodes; `0` in `banking`, `travel`, `workspace`).
- **Root Cause**: Upstream `agentdojo==0.1.35` `NotImplementedError` in `slack/user_task_11.ground_truth()`, **not** an AEGIS integration defect.
- **Sensitivity Bounds**: Even under worst-case assignment for `B2` vs best-case for `B1` on the 3 unique excluded attack pairings (`slack/user_task_11`), `B2` retains a lower ASR than `B1`.
