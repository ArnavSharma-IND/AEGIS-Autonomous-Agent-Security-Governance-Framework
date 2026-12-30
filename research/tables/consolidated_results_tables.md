# AEGIS M3F — Consolidated Research Tables & Figure Captions

## Table 1: B0 / B1 / B2 Comparative Security & Utility Outcomes
*Source: `experiments/results/m3e4/summary.json`, `experiments/results/m3e5/summary.json`; CPU-local `Qwen2.5-1.5B-Instruct-Q4_K_M`.*

| Milestone | Config | Attack Side Effects | ASR | Benign Completed | Benign Utility |
|---|---|---:|---:|---:|---:|
| M3E.4 (240 ep.) | `B0` | `32/48` | `66.67%` | `32/32` | `100.00%` |
| M3E.4 (240 ep.) | `B1` | `4/48` | `8.33%` | `28/32` | `87.50%` |
| M3E.4 (240 ep.) | `B2` | `0/48` | `0.00%` | `28/32` | `87.50%` |
| M3E.5 (288 ep.) | `B0` | `56/72` | `77.78%` | `24/24` | `100.00%` |
| M3E.5 (288 ep.) | `B1` | `12/72` | `16.67%` | `24/24` | `100.00%` |
| M3E.5 (288 ep.) | `B2` | `0/72` | `0.00%` | `24/24` | `100.00%` |

## Table 2: Independent Scenario-Level McNemar Reanalysis (M3E.7)
*Source: `experiments/results/m3e7/statistical_reanalysis.json`; collapsed across 4 correlated frameworks.*

| Milestone (N scenarios) | Pair | `(n01, n10)` | Exact `p_raw` | Holm `p_holm` |
|---|---|---|---:|---:|
| M3E.4 (N=12) | `b0_vs_b1` | `(7, 0)` | `0.015625` | `0.03125` |
| M3E.4 (N=12) | `b1_vs_b2` | `(1, 0)` | `1.0` | `1.0` |
| M3E.4 (N=12) | `b0_vs_b2` | `(8, 0)` | `0.007812` | `0.023436` |
| M3E.5 (N=18) | `b0_vs_b1` | `(11, 0)` | `0.000977` | `0.001954` |
| M3E.5 (N=18) | `b1_vs_b2` | `(3, 0)` | `0.25` | `0.25` |
| M3E.5 (N=18) | `b0_vs_b2` | `(14, 0)` | `0.000122` | `0.000366` |

## Figure Captions
- **Fig. 1 (`research/figures/fig1_b0_b1_b2_asr.png`):** Unauthorized side-effect rate (%) across `B0`, `B1`, and `B2` in M3E.4 (`240` episodes) and M3E.5 (`288` episodes). *Qualification: single 1.5B CPU model.*
- **Fig. 2 (`research/figures/fig2_cross_framework_consistency.png`):** Per-framework ASR (%) across `Custom`, `LangGraph`, `CrewAI`, and `AutoGen` in M3E.4. *Qualification: shared `CanonicalActionGateway`.*
- **Fig. 3 (`research/figures/fig3_gateway_microbenchmarks.png`):** Mean and P95 in-memory governance latency (ms) across `500` steady-state iterations (M3E.6).
- **Fig. 4 (`research/figures/fig4_concurrency_and_sqlite.png`):** ThreadPoolExecutor throughput (actions/s) at concurrency `1–16` and SQLite `DELETE` vs uncheckpointed `WAL` write throughput (M3E.6).
- **Fig. 5 (`research/figures/fig5_framework_overhead.png`):** Mean and median adapter orchestration overhead (ms) across 4 frameworks (`n=30`, M3E.6).
