# AEGIS M3F.5 — MIT License Review

**Date:** 2026-12-21  
**License Selected & Authorized by User:** **MIT License**  
**Root License File:** `LICENSE`  
**Copyright Line:** `Copyright (c) 2026 Arnav Sharma`

---

## 1. License Verification
- Standard OSI-approved MIT License text used verbatim in `LICENSE`.
- No custom restrictions, Apache-2.0 clauses, or Research-Only terms included.
- Copyright holder (`Arnav Sharma`) and year (`2026`) match user authorization.

---

## 2. Third-Party Dependency & Asset Scope
The MIT License in `LICENSE` applies to the AEGIS codebase and documentation authored by Arnav Sharma. It does **not** automatically grant rights to third-party dependencies, external datasets, model weights, or runtime binaries:

| Component / Extra (`pyproject.toml`) | Upstream License Category | Notes |
|---|---|---|
| Core (`pydantic`, `pyyaml`, `python-dotenv`) | Permissive (`MIT`) | Compatible with MIT distribution. |
| Dev (`pytest`, `pytest-asyncio`, `ruff`) | Permissive (`MIT`) | Development-only; not required at runtime. |
| Optional Frameworks (`langgraph`, `langchain-core`, `crewai`, `autogen-agentchat`, `autogen-core`) | Permissive (`MIT` / `Apache-2.0` / `CC-BY-4.0` where applicable) | User-installed optional extras; review transitive notices if bundling binaries/wheels. |
| Optional Research (`numpy`, `pandas`, `matplotlib`, `agentdojo==0.1.35`) | Permissive (`BSD-3-Clause` / `MIT`) | Benchmark task definitions (`agentdojo`) remain governed by upstream ETH SpyLab license. |
| Excluded Local Assets (`local_runtime/`) | Upstream `llama.cpp` (`MIT`) & Qwen2.5-1.5B (`Apache-2.0` / Qwen terms) | **Excluded** from `release_candidate/`; users obtain separately per `REPRODUCIBILITY.md`. |
