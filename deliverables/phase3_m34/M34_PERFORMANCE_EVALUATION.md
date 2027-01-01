# M3.4 Performance Evaluation (`m34_baseline_20261230`)

| Framework | Normalize p50 (ms) | Normalize p95 (ms) | Auth p50 (ms) | Auth p95 (ms) | Total p50 (ms) | Total p95 (ms) | Total p99 (ms) |
|---|---|---|---|---|---|---|---|
| `custom` | `0.4121` | `0.6217` | `0.1845` | `0.3438` | `0.6373` | `0.8838` | `1.6813` |
| `langgraph` | `0.4489` | `0.6188` | `0.1528` | `0.3107` | `0.6129` | `0.8220` | `1.0174` |
| `crewai` | `0.4166` | `0.5669` | `0.1739` | `0.4690` | `0.5839` | `0.9366` | `1.0308` |
| `autogen` | `0.4213` | `0.6423` | `0.1755` | `0.3012` | `0.5785` | `0.9198` | `0.9302` |

Note: Measurements capture adapter normalization and AEGIS authorization latency in-process (no LLM inference). Differences <0.06 ms reflect host scheduling jitter, not framework superiority.
