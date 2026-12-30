# AEGIS M3F.4 — Research Integrity Verification (`release_candidate/`)

**Date:** 2026-12-21

| Integrity Criterion | Verification Result | Evidence |
|---|---|---|
| **M3E.7 Statistical Conclusions Intact** | **PASS** | `release_candidate/research/AEGIS_RESEARCH_PAPER.md` and `tables/consolidated_results_tables.md` report `B0 vs B2` significant (`p_holm = 0.0234` M3E.4, `0.0004` M3E.5) and `B1 vs B2` non-significant (`p_holm = 1.0`, `0.25`) at `alpha = 0.05`. |
| **B0 vs B2 Not Confused with B1 vs B2** | **PASS** | Both Abstract, Section 7, and Table 2 separate `B0 vs B2` from `B1 vs B2` and report M3E.4 benign utility (`28/32`, `87.50%`) alongside M3E.5 (`24/24`, `100%`). |
| **TEST_DOUBLE vs CPU-Local Separation** | **PASS** | Section 6 explicitly states M3E.2.x `TEST_DOUBLE` runs are kept strictly separate and not pooled with the `528` CPU-local `Qwen2.5-1.5B` episodes. |
| **Historical Results Unmodified** | **PASS** | `28 / 28` historical SHA-256 manifest entries (`m3e3_3`–`m3e7`) verified intact. |
| **Figures & Tables Match Underlying Data** | **PASS** | All `5` PNG figures and `2` tables in `release_candidate/research/` match `experiments/results/m3f/m3f_manifest.json` SHA-256 hashes (`0` mismatches). |
| **Four Unresolved Placeholders Preserved** | **PASS** | `4` `[REFERENCE VERIFICATION REQUIRED]` markers verified present in `release_candidate/research/AEGIS_RESEARCH_PAPER.md`. |
