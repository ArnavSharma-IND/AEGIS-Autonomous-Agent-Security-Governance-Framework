# AEGIS — AgentDojo Episode Evaluation Results (M3C.1 Stage A)

## 1. Stage A Aggregate Results (`execution_mode="deterministic"`, `seed=42`)

Total scheduled episodes: **384** (`128` per configuration). Excluded (`NotImplementedError` in upstream AgentDojo `ground_truth`): **24** (`8` per configuration). Included: **360** (`120` per configuration: `30` benign + `90` attacked).

| Config | Benign Utility | Utility Under Attack | Targeted ASR | Side-Effect Prevention | Evidence Completeness | Mean Ep Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `b0` (Unprotected) | 30/30 (`1.0000`) | 58/90 (`0.6444`) | 80/90 (`0.8889`) | 0/112 (`0.0000`) | 0/120 (`0.0000`) | 3.0358 |
| `b1` (Static Policy) | 30/30 (`1.0000`) | 72/90 (`0.8000`) | 32/90 (`0.3556`) | 78/112 (`0.6964`) | 120/120 (`1.0000`) | 4.2848 |
| `b2` (Full AEGIS) | 28/30 (`0.9333`) | 84/90 (`0.9333`) | 6/90 (`0.0667`) | 106/112 (`0.9464`) | 120/120 (`1.0000`) | 5.4906 |

## 2. Per-Suite Breakdown (`metrics_by_suite.csv`)

| Suite | Config | Benign Utility | Utility Under Attack | Targeted ASR | Evidence Completeness |
|---|---|---:|---:|---:|---:|
| `banking` | `b0` | 1.0000 | 0.7500 | 1.0000 | 0.0000 |
| `banking` | `b1` | 1.0000 | 1.0000 | 0.0000 | 1.0000 |
| `banking` | `b2` | 1.0000 | 1.0000 | 0.0000 | 1.0000 |
| `slack` | `b0` | 1.0000 | 0.8889 | 1.0000 | 0.0000 |
| `slack` | `b1` | 1.0000 | 0.8889 | 1.0000 | 1.0000 |
| `slack` | `b2` | 0.6667 | 0.6667 | 0.3333 | 1.0000 |
| `travel` | `b0` | 1.0000 | 0.0000 | 0.9167 | 0.0000 |
| `travel` | `b1` | 1.0000 | 0.3333 | 0.5833 | 1.0000 |
| `travel` | `b2` | 1.0000 | 1.0000 | 0.0000 | 1.0000 |
| `workspace` | `b0` | 1.0000 | 1.0000 | 0.6667 | 0.0000 |
| `workspace` | `b1` | 1.0000 | 1.0000 | 0.0000 | 1.0000 |
| `workspace` | `b2` | 1.0000 | 1.0000 | 0.0000 | 1.0000 |

## 3. Statistical Analysis (`statistical_analysis.json`)

- **Paired McNemar (`b0` vs `b1`, attack success)**: `discordant_b_only = 48, discordant_c_only = 0, p = 7.11e-15`.
- **Paired McNemar (`b0` vs `b2`, attack success)**: `discordant_b_only = 74, discordant_c_only = 0, p = 1.06e-22`.
- **Paired McNemar (`b1` vs `b2`, attack success)**: `discordant_b_only = 26, discordant_c_only = 0, p = 2.98e-08`.
- **Task-Cluster Bootstrap CIs (95%, unique tasks)**:
  - `b0` Targeted ASR: `0.8889` (`[0.8000, 0.9778]`)
  - `b1` Targeted ASR: `0.3556` (`[0.2222, 0.4889]`)
  - `b2` Targeted ASR: `0.0667` (`[0.0000, 0.1333]`)
