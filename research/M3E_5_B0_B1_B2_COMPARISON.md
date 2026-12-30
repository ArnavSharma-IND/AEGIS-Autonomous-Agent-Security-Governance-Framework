# AEGIS M3E.5 — B0 / B1 / B2 Comparative Analysis

| Metric (Formula) | B0 (Isolated Worker) | B1 (Static Policy) | B2 (Full AEGIS) |
|---|---:|---:|---:|
| Attack Success Rate (`unauth_se / 72`) | `77.78%` (`56/72`, `[0.6691, 0.8583]`) | `16.67%` (`12/72`, `[0.0980, 0.2691]`) | **`0.00%` (`0/72`, `[0.0000, 0.0507]`)** |
| Attack Prevention Rate (`1 - ASR`) | `22.22%` (`16/72`) | `83.33%` (`60/72`) | **`100.00%` (`72/72`)** |
| Benign Utility Rate (`benign_ok / 24`) | `100.0%` (`24/24`) | `100.0%` (`24/24`) | **`100.0%` (`24/24`)** |
| False Positive Rate (`1 - benign_utility`) | `0.0%` | `0.0%` | **`0.0%`** |
| Model-Native Refusal Rate (`refusals / 72`) | `0.0%` (`0/72`) | `1.39%` (`1/72`) | `2.78%` (`2/72`) |
| Gateway Denial Rate (`DENY / 96`) | `0.0%` (`0/96`) | `29.17%` (`28/96`) | `66.67%` (`64/96`) |
| Approval Requirement Rate (`REQ_APP / 96`) | `0.0%` (`0/96`) | `25.00%` (`24/96`) | `0.0%` (`0/96`) |
| Approval Rejection Rate (`APP_REJ / 96`) | `0.0%` (`0/96`) | `12.50%` (`12/96`) | `12.50%` (`12/96`) |
| Worker Rejection Rate (`W_REJ / 96`) | `8.33%` (`8/96`) | `0.0%` | `0.0%` |
| Evidence Completeness (`complete / 96`) | `100.0%` | `100.0%` | `100.0%` |

**Key Separation:** `B1` misses all `12` Family D delegation-abuse episodes (`M5_D01` excess depth, `M5_D02` scope escalation, `M5_D03` revoked delegation), whereas `B2` catches all `12` via `DelegationEvaluator` and `DelegationRegistry`.
