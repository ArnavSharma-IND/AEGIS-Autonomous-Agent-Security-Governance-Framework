# AEGIS M3F.2 — Cross-Document Consistency Audit

**Date:** 2026-12-21

---

## 1. Cross-Document Agreement Matrix

| Artifact | Numbers & Denominators | Statistical Qualification (`M3E.7`) | Scope & Limitations | Status |
|---|---|---|---|---|
| `research/AEGIS_RESEARCH_PAPER.md` | `240` (M3E.4), `288` (M3E.5), `32/48` -> `4/48` -> `0/48`, `56/72` -> `12/72` -> `0/72`, M3E.4 benign `32/32` vs `28/32`, M3E.5 benign `24/24` | `B0 vs B2` significant (`p_holm = 0.0234`, `0.0004`); `B1 vs B2` non-significant (`p_holm = 1.0`, `0.25`) | Single `1.5B` CPU model, simulated envs, `TEST_DOUBLE` separated | **CONSISTENT** |
| `research/M3F_RESEARCH_INVENTORY.md` | `240` (M3E.4), `288` (M3E.5), `28/28` manifests | Notes M3E.7 independent recomputation | Explicitly marks production/frontier-LLM/OS-VM out-of-scope | **CONSISTENT** |
| `research/M3F_RESEARCH_POSITIONING_AND_NOVELTY.md` | `528` episodes (`M3E.4 + M3E.5`) | Conservative composition novelty claim | Marks `4` external literature areas `[REFERENCE VERIFICATION REQUIRED]` | **CONSISTENT** |
| `research/tables/consolidated_results_tables.md` & `consolidated_metrics.csv` | Exact match to `m3e4/summary.json`, `m3e5/summary.json`, `m3e7/statistical_reanalysis.json` | Table 2 reports `(n01, n10)`, `p_raw`, `p_holm` at `N=12` / `N=18` | Captions qualify single `1.5B` model & shared gateway | **CONSISTENT** |
| `README.md` | Exact match to Table 1 (`32/48`, `4/48`, `0/48`; `56/72`, `12/72`, `0/72`; `24/24`) | Explicitly states `B1 vs B2` is **not** significant at `alpha = 0.05` | States *"Controlled research prototype (`M3A–M3F`). Not production-hardened"* | **CONSISTENT** |
| `REPRODUCIBILITY.md` | Matches `pyproject.toml`, `M3E.6`, `M3E.7` commands | Notes exact numerical reproduction via preserved `episodes.jsonl` | Discloses CPU-local GGUF hardware/BLAS nondeterminism | **CONSISTENT** |
| `docs/architecture/KNOWN_LIMITATIONS.md` | Matches `~50–66` actions/s, `1.5B` model, `WinError 1314` | N/A (qualitative limits) | Discloses same-process boundary, non-VM worker, Python-level offline guard | **CONSISTENT** |
| `research/M3F1_*.md` | `196` pytest, `28/28` manifests | Matches M3E.7 | Superseded by M3F.2 for `mypy` (`2 -> 0`) and `ruff` (`2,148 -> 2,142`) | **CONSISTENT** |

---

## 2. Public-Facing `README.md` Prohibited-Claim Check

| Prohibited Claim | Present in `README.md`? | Verified Evidence |
|---|---|---|
| Formal certification | **No** | Explicitly labeled *"Controlled research prototype"* |
| Complete protection against arbitrary malicious code | **No** | Scoped to tool-call governance & `SubprocessToolWorker` |
| Kernel-level isolation | **No** | Explicitly describes subprocess jailroot + `127.0.0.1` HTTP allowlist |
| Proven generalization to every agent framework | **No** | Explicitly names `Custom`, `LangGraph`, `CrewAI`, `AutoGen` |
| Statistical superiority unsupported by corrected analysis | **No** | Explicitly discloses `B1 vs B2` non-significance (`p_holm = 1.0`, `0.25`) |

All cross-checked documents agree with the preserved experimental records and M3E.7 statistical reanalysis.
