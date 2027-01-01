# M3.5 Paired Comparison Analysis

## Family H1: Framework Governed Latency vs `custom` (`m34_expiry_correction_20261230`, `n = 19`)
Null hypothesis `H0`: median/mean paired difference `fw - custom = 0 ms`. Alternative `H1`: nonzero difference.

| Comparison | `n` | Mean Diff (ms) | Paired Bootstrap 95% CI (ms) | Raw `p` | Interpretation |
|---|---|---|---|---|---|
| `langgraph - custom` | `19` | `-0.000095` | `[-0.028142, 0.019637]` | `0.997900` | No detectable difference |
| `crewai - custom` | `19` | `-0.010295` | `[-0.055453, 0.024768]` | `0.670433` | No detectable difference |
| `autogen - custom` | `19` | `-0.008200` | `[-0.038032, 0.011100]` | `0.926507` | No detectable difference |

## Phase 1 vs Phase 2 McNemar Check
`n_paired_cases = 0` under automated `case_id` join (schema mismatch in historical Drawerrr JSONL); not claimed as a statistically tested comparison here.
