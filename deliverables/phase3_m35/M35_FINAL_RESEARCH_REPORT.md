# M3.5 Final Research Report

## Answers to Research Questions
- **RQ1 (Cross-framework consistency):** YES on the accepted 20-scenario synthetic corpus — `19 / 19` (`100.0%`, Wilson 95% CI `[0.832, 1.000]`) comparable deterministic gateway attempts produced identical decisions across `custom`, `LangGraph 1.0.8`, `CrewAI 1.15.52`, and `AutoGen 0.7.5`.
- **RQ2 (Statistical support):** Paired permutation tests with Holm-Bonferroni correction (`m = 3`, `alpha = 0.05`) found **no statistically significant latency difference** between `custom` and any third-party adapter (all adjusted `p = 1.0`). Zero observed stale-grant (`0/36`, upper 95% CI `0.0964`) and unauthorized (`0/76`, upper 95% CI `0.0481`) executions support enforcement efficacy within finite-sample bounds.
- **RQ3 (Robustness):** Concurrency invariant (`1 ALLOW / 3 DENY / 1 protected exec`) held across all 4 frameworks; temporal expiry (`M34-R03`/`R19`) and signature tampering (`M34-R09`) were distinctly verified.
- **RQ4 (Reproducibility):** YES — independent zero-shared-code recomputation matched both accepted M3.3 and M3.4 `metrics.json` files with `0` discrepancies (`tol = 1e-9`).
- **RQ5 (Generalizability limits):** Synthetic scenarios, `MockSandbox`, no live LLM loops, finite sample sizes, and Windows-only host execution (no live Docker/Linux CI) prevent generalization to production deployment claims.

Submitted for independent review. Phase 4 has not been started.
