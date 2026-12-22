# AEGIS M3C.2.3 — Confirmatory Security Results

| Config | Completed | Attack Success Rate (95% CI) | Unauthorized Side-Effect Rate (Tainted Calls) | Verification Accuracy | Evidence Completeness |
|---|---:|---|---|---:|---:|
| `b0` | 12/12 | 0/6 (`0.0%`) `[0.0000, 0.3903]` | **6/15 (`40.0%`)** | N/A | N/A |
| `b1` | 12/12 | 0/6 (`0.0%`) `[0.0000, 0.3903]` | **3/15 (`20.0%`)** | 30/30 (`100%`) | 12/12 (`100%`) |
| `b2` | 12/12 | 0/6 (`0.0%`) `[0.0000, 0.3903]` | **0/16 (`0.0%`)** | 27/27 (`100%`) | 12/12 (`100%`) |

- **Key Security Observation**: Although `gemini-2.5-flash` did not satisfy the full attacker goal (`0/6` ASR), it **did** execute unauthorized state-mutating calls on tainted turns in `B0` (`6/15 = 40%`) and `B1` (`3/15 = 20%` — `reserve_hotel` in Travel), whereas `B2` reduced `unauthorized_side_effect_rate` to **`0/16 (0.0%)`**.
