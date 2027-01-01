# M3.5 Holm-Bonferroni Multiple-Comparison Correction

Family H1 (`m = 3`, `alpha = 0.05`): Paired total governed latency vs `custom` on `m34_expiry_correction_20261230`.

| Hypothesis | Family Size `m` | Raw `p` | Holm-Adjusted `p` | `alpha` | Reject `H0`? |
|---|---|---|---|---|---|
| `crewai_vs_custom_total_ms` | `3` | `0.670433` | `1.000000` | `0.05` | **No** |
| `autogen_vs_custom_total_ms` | `3` | `0.926507` | `1.000000` | `0.05` | **No** |
| `langgraph_vs_custom_total_ms` | `3` | `0.997900` | `1.000000` | `0.05` | **No** |

Conclusion: After Holm-Bonferroni correction, no framework exhibits statistically significant latency overhead relative to `custom`.
