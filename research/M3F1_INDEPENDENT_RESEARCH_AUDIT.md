# AEGIS M3F.1 — Independent Research Claim Audit

## 1. Statistical Correctness (`research/AEGIS_RESEARCH_PAPER.md`, `research/tables/consolidated_results_tables.md`)
- **Scenario-Level Independence Preserved:** Confirmed `AEGIS_RESEARCH_PAPER.md` (Abstract, Section 7) and `consolidated_results_tables.md` (Table 2) report M3E.7's corrected scenario-level McNemar results (`N=12` M3E.4, `N=18` M3E.5) rather than pooled framework-scenario pairs.
- **`B0` vs `B2` Significance:** Correctly reported (`p_holm = 0.0234` in M3E.4, `p_holm = 0.0004` in M3E.5).
- **`B1` vs `B2` Non-Significance:** Explicitly stated as **not statistically significant** at `alpha = 0.05` (`p_holm = 1.0` in M3E.4, `p_holm = 0.25` in M3E.5).
- **Exact Denominators & Data Agreement:** All figures in `AEGIS_RESEARCH_PAPER.md` match `experiments/results/m3e4/summary.json`, `m3e5/summary.json`, `m3e6/summary.json`, and `m3e7/statistical_reanalysis.json`.

## 2. Research Claims & Scope Discipline
- Distinguishes `TEST_DOUBLE` (M3E.2.x) from genuine CPU-local `Qwen2.5-1.5B` (M3E.3.1–M3E.6) and notes no cloud-LLM evaluation was run in M3E.4–M3E.6.
- Explicitly discloses `B0` retained `SubprocessToolWorker` sandbox controls, same-process Python threat boundaries, Windows symlink limitations (`WinError 1314`), and uncheckpointed `SQLite WAL` caveats.
- Novelty (`M3F_RESEARCH_POSITIONING_AND_NOVELTY.md` Section 2) conservatively claims unified composition rather than claiming individual primitives are novel.
