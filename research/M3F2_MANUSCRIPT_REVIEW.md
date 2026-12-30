# AEGIS M3F.2 — Manuscript Review & Strengthening Report

**Date:** 2026-12-21  
**Reviewed File:** `research/AEGIS_RESEARCH_PAPER.md`  
**Authoritative References:** `experiments/results/m3e4/summary.json`, `m3e5/summary.json`, `m3e6/summary.json`, `m3e7/statistical_reanalysis.json`, `research/tables/consolidated_results_tables.md`, `research/M3F_RESEARCH_POSITIONING_AND_NOVELTY.md`.

---

## 1. Findings & Traceable Edits Applied

| Section | Issue Identified | Correction Applied |
|---|---|---|
| **Abstract** | Pooled counts (`32/48`, `56/72`) appeared directly adjacent to scenario-level Holm p-values (`0.0234`, `0.0004`), and M3E.4 benign utility (`28/32`, `87.50%`) was omitted while M3E.5 (`24/24`, `100%`) was highlighted. | Explicitly paired pooled framework-episode counts with scenario-level counts (`8/12 -> 0/12`, `N=12`; `14/18 -> 0/18`, `N=18`) and reported M3E.4 benign utility (`28/32`, `87.50%` vs `B0` `32/32`) alongside M3E.5 (`24/24`, `100%`). |
| **Section 1 (Contributions)** | Contribution list did not explicitly state that individual primitives are established techniques. | Added explicit conservative framing matching `M3F_RESEARCH_POSITIONING_AND_NOVELTY.md`: *"Individual enforcement primitives ... are established security techniques; AEGIS's contribution lies in their unified, framework-independent runtime composition."* |
| **Section 2 & References** | All 4 `[REFERENCE VERIFICATION REQUIRED]` items remain unverified via direct browser inspection. | **Left all placeholders intact** per M3F.2 research-integrity rules (`M3F2_REFERENCE_VERIFICATION_REPORT.md`). |
| **Section 6 (Methodology)** | Did not explicitly separate earlier `TEST_DOUBLE` runs from the `528` CPU-local episodes. | Added explicit statement that `M3E.2.x` `TEST_DOUBLE` runs are kept strictly separate and not pooled into `M3E.4–M3E.5`. |
| **Section 7 (Results)** | Omitted M3E.4 benign utility (`28/32` vs `32/32`) and did not distinguish controlled raw-record reproducibility from live LLM reruns in M3E.7. | Added M3E.4 benign utility (`32/32` `B0`, `28/32` `B1`/`B2`) and clarified that M3E.7 recomputed preserved `episodes.jsonl` / `summary.json` records rather than re-running live LLM inference. |
| **Section 8 (Discussion)** | Used `>97%` prompt-compliance phrasing without a direct denominator in `summary.json`. | Replaced with exact observed M3E.5 natural refusal counts (`0/72` under `B0` and `1/72` under `B1` in `experiments/results/m3e5/summary.json`). |
| **Section 9 (Limitations)** | Did not note `4` correlated frameworks sharing one `CanonicalActionGateway` or GGUF BLAS/hardware nondeterminism. | Added both qualifications explicitly to Limitations #1 and #2. |

---

## 2. Preserved Statistical & Integrity Boundaries
- `B0 vs B2`: Statistically significant at the corrected independent scenario unit (`p_holm = 0.0234` in M3E.4, `p_holm = 0.0004` in M3E.5).
- `B1 vs B2`: **Not statistically significant** at `alpha = 0.05` (`p_holm = 1.0` in M3E.4, `p_holm = 0.25` in M3E.5).
- No unverified citations were inserted; no historical experiment files or manifests were modified.
