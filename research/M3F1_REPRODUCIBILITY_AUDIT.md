# AEGIS M3F.1 — Reproducibility Audit

- **Figure & Table Regeneration:** Executed `python -m experiments.m3f_generate_figures_and_tables` using preserved JSON outputs (`m3e4/summary.json`, `m3e5/summary.json`, `m3e6/summary.json`, `m3e7/statistical_reanalysis.json`). All `5` PNG figures and `2` table files (`consolidated_metrics.csv`, `consolidated_results_tables.md`) regenerated cleanly.
- **Data Consistency:** Verified CSV/Markdown tables match `AEGIS_RESEARCH_PAPER.md` Section 7 and M3E.7 recomputations.
- **Track Separation:** `REPRODUCIBILITY.md` cleanly separates unit tests (`pytest`), deterministic benchmarks (`m3e6 --skip-llm`), independent raw-data audits (`m3e7_claim_verification`), and CPU-local LLM runs (noting minor GGUF token nondeterminism across hardware).
