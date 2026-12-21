# AEGIS M3F.3 — Proposed Release File Inventory

**Date:** 2026-12-21  
**Staging Directory:** `release_staging/` (copies only; original workspace files preserved untouched)

| Path / Directory | Classification | Rationale |
|---|---|---|
| `aegis/`, `policies/`, `tests/`, `docs/`, `benchmarks/` | **Include** | Core package, policies, offline tests, architecture docs |
| `experiments/` (excluding any runtime caches) | **Include** | Reproducibility scripts and preserved `experiments/results/` manifests |
| `README.md`, `REPRODUCIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CITATION.cff`, `RELEASE_NOTES.md`, `LICENSE_REVIEW.md`, `.gitignore`, `.env.example`, `pyproject.toml`, `requirements.txt`, `Dockerfile`, `docker-compose.yml` | **Include** | Public package metadata, documentation, and container definitions |
| `research/AEGIS_RESEARCH_PAPER.md`, `research/figures/`, `research/tables/`, `research/M3F*.md` (14 clean reports) | **Include** | Manuscript, publication figures/tables, and path-free audit reports |
| `research/M3F*.md` (reports with local Windows workspace/Chrome paths) | **Include after redaction** | Sanitized in `release_staging/research/` (`<AEGIS_ROOT>`, `<CHROME_USER_DATA>`, `<USER_HOME>`) |
| `.env` | **Exclude** | Local environment configuration & API key slot |
| `local_runtime/` | **Exclude** | Local GGUF model weights (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`) & `llama.cpp` binaries |
| `.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, `__pycache__/`, `*.db`, `*.sqlite*`, `sandbox_workspace/` | **Exclude** | Local caches, databases, and scratch artifacts |
| `LICENSE`, dedicated `.git/`, `release_staging/` cleanup | **User decision required** | Owner must choose license, run `git init` inside `AEGIS/`, and exclude `release_staging/` before committing |
