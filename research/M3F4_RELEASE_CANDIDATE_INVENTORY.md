# AEGIS M3F.4 — Release Candidate Structure & Inventory

**Date:** 2026-12-21  
**Candidate Directory:** `release_candidate/` (`438` files, `4.322 MB`)  
**Machine-Readable Manifest:** `research/M3F4_RELEASE_CANDIDATE_MANIFEST.json`

---

## 1. Whitelisted Candidate Structure (`438` files vs `956` in `release_staging/`)

| Category | Count | Contents | Classification |
|---|---:|---|---|
| `essential_root` | `14` | `README.md`, `REPRODUCIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CITATION.cff`, `RELEASE_NOTES.md`, `LICENSE_REVIEW.md`, `.gitignore`, `.env.example`, `pyproject.toml`, `requirements.txt`, `Dockerfile`, `docker-compose.yml` | Essential public files |
| `core_source` (`aegis/`) | `90` | Canonical gateway, engines, framework adapters (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`), worker & environments | Essential public files |
| `policies` (`policies/`) | `1` | Default YAML policy | Essential public files |
| `tests` (`tests/`) | `60` | Full offline unit, security, adapter, and integration test suite | Essential public files |
| `documentation` (`docs/`) | `11` | `10` files in `docs/architecture/` + `docs/FRAMEWORK_INTEGRATIONS.md` | Essential public files |
| `benchmarks_repro` (`benchmarks/`) | `43` | Benchmark code, YAML configs, and `exp_20261216T094626Z_8a2b8239.jsonl` (referenced by `tests/benchmarks/`) | Useful supplementary / test-required |
| `experiments_repro` (`experiments/`) | `179` | Experiment scripts + `m3d*`, `m3e*`, `m3f/` manifests & summaries | Useful supplementary / reproducibility |
| `research_public` (`research/`) | `40` | `AEGIS_RESEARCH_PAPER.md`, `5` PNG figures, `2` tables, and `32` `M3F*` audit/release reports (`13` sanitized for local paths) | Manuscript + release audit trail |

---

## 2. Excluded Files (`518` files removed from `release_staging/`)
- `~312` internal `M3A–M3E` milestone working notes in `research/` (preserved in workspace `research/`, excluded from public candidate).
- `experiments/results/agentdojo/`, `experiments/results/cross_framework/`, and `_m3c3_regression_tmp/` duplicate/temporary test outputs.
- `benchmarks/results/figures/` and older `M3A` raw output dumps not required by `pytest`.
- Local-only assets (`.env`, `local_runtime/`, `.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, `*.db`, `LICENSE`, `.git`).

---

## 3. File-by-File Transformation Summary
- **Unchanged Copies:** `425 / 438` (`sha256_candidate == sha256_original`).
- **Sanitized Copies:** `13 / 438` (`research/M3F*.md` reports where local Windows user paths `C:\Users\Arnav...` / Chrome profile paths were redacted to `<AEGIS_ROOT>`, `<CHROME_USER_DATA>`, `<USER_HOME>`). Original files in `research/` remain untouched.
