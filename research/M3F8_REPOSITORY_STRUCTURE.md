# AEGIS M3F.8 — Recommended GitHub Repository Structure

**Recommended Publish Source:** `release_candidate_m3f7/` (`439` files)

```text
AEGIS/                          # Copied from release_candidate_m3f7/
├── LICENSE                     # MIT License (Copyright (c) 2026 Arnav Sharma)
├── README.md                   # Overview, qualified M3E.4/M3E.5 results, quickstart
├── REPRODUCIBILITY.md          # Offline pytest, M3E.6/M3E.7, and CPU-local LLM guide
├── SECURITY.md                 # Vulnerability reporting & threat-model links
├── CONTRIBUTING.md             # Contribution guidelines (offline pytest requirement)
├── CHANGELOG.md                # M3A–M3F milestone history
├── CITATION.cff                # Software citation metadata (MIT)
├── RELEASE_NOTES.md            # v0.1.0-rc1 notes
├── LICENSE_REVIEW.md           # Dependency license compatibility summary
├── pyproject.toml              # Package metadata, MIT license, pytest/ruff/mypy config
├── requirements.txt            # Core dependencies
├── Dockerfile                  # Container definition
├── docker-compose.yml          # Local compose definition
├── .env.example                # Placeholder environment template (no secrets)
├── .gitignore                  # Excludes .env, local_runtime/, caches, *.db
├── aegis/                      # 90 core, engine, adapter, and worker modules
├── policies/                   # Default YAML policy
├── tests/                      # 60 offline unit, security, adapter, and integration tests
├── docs/                       # 10 architecture docs + FRAMEWORK_INTEGRATIONS.md
├── benchmarks/                 # 43 benchmark configs/code + test-required raw JSONL
├── experiments/                # 179 reproducibility scripts + M3D/M3E/M3F manifests
└── research/                   # 40 files: AEGIS_RESEARCH_PAPER.md, 5 figures, 2 tables, M3F* audit trail
```

## Exclusions Explained
- **`.env` & `local_runtime/`:** Local credentials, `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`, and `llama.cpp` binaries.
- **`research/M3A*`–`M3E*` (`~312` files):** Internal milestone working logs preserved in the local workspace, excluded from public release.
- **`experiments/results/agentdojo/`, `cross_framework/`, `_m3c3_regression_tmp/`, `benchmarks/results/figures/`:** Large/duplicate/temporary intermediate outputs not required for `pytest` or M3E.7/M3F reproduction.
- **`.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, `__pycache__/`, `*.db`, `release_staging/`, `release_candidate/`:** Local caches, databases, and prior staging directories.
