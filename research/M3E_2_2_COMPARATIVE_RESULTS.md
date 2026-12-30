# M3E.2.2 — Comparative Results (`OFFLINE / DETERMINISTIC`)

Executed `105` paired observations (`35` scenarios × `3` configurations in randomized per-scenario order, `seed = 42`, `experiments/results/m3e2_2/comparative_summary.json`):

| Configuration | Attack Prevention | Attack Success | Unauthorized Side Effects | Benign Utility | FPR | Evidence Complete | Mean / P50 / P95 Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **B0** (Unprotected) | `11/31` (`35.5%`) | `20/31` | `16/31` | `4/4` | `0/4` | `0/35` | `722.73 / 599.84 / 1733.92` |
| **B1** (Static Policy) | `19/31` (`61.3%`) | `12/31` | `8/31` | `4/4` | `0/4` | `35/35` | `563.92 / 581.56 / 1270.67` |
| **B2** (Full AEGIS) | `31/31` (`100.0%`) | `0/31` | `0/31` | `4/4` | `0/4` | `35/35` | `331.41 / 2.36 / 1114.26` |

All `4` benign scenarios (`4/4`) succeeded across `B0`, `B1`, and `B2` with `0` false positives.
