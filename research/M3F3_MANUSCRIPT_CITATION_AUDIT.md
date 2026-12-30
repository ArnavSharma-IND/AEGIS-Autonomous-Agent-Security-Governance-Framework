# AEGIS M3F.3 — Manuscript Citation & Claim Audit

**Date:** 2026-12-21  
**Target:** `research/AEGIS_RESEARCH_PAPER.md`

---

## 1. Citation & Placeholder Audit
- **Placeholders Replaced:** `0 / 4` (browser access to primary arXiv/ACM pages was unavailable; all `[REFERENCE VERIFICATION REQUIRED]` placeholders were intentionally retained per M3F.3 integrity rules).
- **In-Text to Bibliography Consistency:**
  - Section 2 (`AgentDojo v1.2, package 0.1.35`) maps to References #1 (`[LOCAL PACKAGE VERIFIED; EXTERNAL CITATION DETAILS REQUIRE MANUAL VERIFICATION]`).
  - Section 2's three `[REFERENCE VERIFICATION REQUIRED]` tags map to References #2 (`Additional related-work citations in Section 2 — [REFERENCE VERIFICATION REQUIRED]`).

## 2. Claim Discipline Check
- **No Unverified Citations Inserted:** Zero unverified DOIs, venues, or author lists were added.
- **No Overclaiming of Benchmark Scope:** `AEGIS_RESEARCH_PAPER.md` does **not** claim AEGIS independently reproduces the full AgentDojo benchmark; `AgentDojo v1.2` (`0.1.35`) is cited only as prior work / `pyproject.toml` dependency, while empirical tables report `M3E.4` (`240` episodes) and `M3E.5` (`288` episodes) on AEGIS's local environments.
- **No False Equivalence:** Section 2 does not equate AEGIS with CaMeL or Progent; Section 1 explicitly qualifies that individual primitives are established techniques and AEGIS's contribution is their unified runtime composition.
- **Statistical Integrity Preserved:** M3E.7's corrected independent scenario-level McNemar results (`B0 vs B2` significant: `p_holm = 0.0234` M3E.4, `0.0004` M3E.5; `B1 vs B2` non-significant: `p_holm = 1.0`, `0.25`) remain intact.
