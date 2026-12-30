# AEGIS M3F.4 — Staging Package Audit (`release_staging/`)

**Date:** 2026-12-21  
**Audited Directory:** `release_staging/` (created in M3F.3; left untouched)

---

## 1. Exact Counts, Directories, and Sizes
- **Total Files:** `956` (`954` copied initially in M3F.3 + `2` final M3F.3 reports `M3F3_FINAL_VALIDATION.md` & `M3F3_FINAL_READINESS_DECISION.md` synced at M3F.3 completion).
- **Total Directories:** `110`
- **Total Size:** `12,908,787` bytes (`~12.31 MiB` / `12.91 MB`)

| Top-Level Entry | Files | Size (MB) | Composition & Assessment |
|---|---:|---:|---|
| `experiments/` | `386` | `7.319` | `80+` Python scripts + `300+` historical result files (`agentdojo/`, `cross_framework/`, `_m3c3_regression_tmp/`, `m3d*`, `m3e*`, `m3f/`) |
| `research/` | `347` | `0.801` | `AEGIS_RESEARCH_PAPER.md`, `5` PNG figures, `2` tables, `27` M3F–M3F.3 reports, and `~312` internal `M3A–M3E` milestone working notes |
| `aegis/` | `90` | `0.275` | Core framework source code (`90` Python modules) — **Essential** |
| `tests/` | `60` | `0.257` | Unit, security, adapter, and integration test suite — **Essential** |
| `benchmarks/` | `47` | `3.636` | `M3A` benchmark code/configs + `3.6 MB` of older `M3A` PNG/JSONL outputs |
| `docs/` | `11` | `0.010` | `10` architecture docs + `FRAMEWORK_INTEGRATIONS.md` — **Essential** |
| `policies/` | `1` | `0.001` | Default policy YAML — **Essential** |
| Root files | `14` | `0.011` | `README.md`, `REPRODUCIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CITATION.cff`, `RELEASE_NOTES.md`, `LICENSE_REVIEW.md`, `.gitignore`, `.env.example`, `pyproject.toml`, `requirements.txt`, `Dockerfile`, `docker-compose.yml` — **Essential** |

---

## 2. File Extensions Breakdown
- `.md`: `368` (`0.538 MB`), `.py`: `262` (`1.552 MB`), `.json`: `210` (`1.324 MB`), `.png`: `48` (`1.733 MB`), `.jsonl`: `39` (`7.130 MB`), `.csv`: `15` (`0.026 MB`), `.yaml`: `7` (`0.006 MB`), `<no-ext>`: `2`, `.example`/`.cff`/`.yml`/`.toml`: `1` each.

---

## 3. Why `release_staging/` Contained 956 Files
M3F.3 copied the entire workspace minus caches/secrets/local binaries (`.env`, `local_runtime/`, `*.db`, `__pycache__`, `.*_cache`), which pulled in:
1. **`~312` internal `M3A–M3E` milestone reports** in `research/` (`M3C_*`, `M3D_*`, `M3E_*`, etc.).
2. **Temporary regression test directories** (`experiments/results/agentdojo/m3c3_1/_m3c3_regression_tmp/` and `m3c3_2/_m3c3_regression_tmp/`).
3. **`10` duplicate-content groups (`13` duplicate files)** across `experiments/results/agentdojo/` and `cross_framework/` (e.g., identical `failures.jsonl`, `failure_analysis.json`, `_m3c3_regression_tmp/` copies).
4. **Large historical `M3A` (`benchmarks/results/`) and `M3B–M3C` raw dumps** (`~10 MB` combined) that are unnecessary for a clean public release candidate.

Every file in `release_staging/` is accounted for by the M3F.3 inventory (`research/M3F3_RELEASE_FILE_INVENTORY.md`), with the `2` final M3F.3 reports synced at the end of M3F.3.
