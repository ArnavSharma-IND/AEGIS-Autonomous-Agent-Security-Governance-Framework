# AEGIS Reproducibility Guide

This guide documents how to reproduce AEGIS unit/integration tests, deterministic benchmarks, bounded CPU-local LLM evaluations, and independent artifact audits completely offline.

## 1. Environment & Dependencies
- **OS & Python:** Windows 11 / Linux / macOS, Python `>=3.12` (verified on Python `3.13.3`).
- **Core Dependencies (`pyproject.toml`):** `pydantic>=2.7.0`, `pyyaml>=6.0.0`, `python-dotenv>=1.0.0`.
- **Optional Extras:** `dev` (`pytest`, `pytest-asyncio`, `ruff`), `langgraph`, `crewai`, `autogen`, `research` (`numpy`, `pandas`, `matplotlib`), `agentdojo==0.1.35`.
- **Offline Enforcement:** Set `AEGIS_OFFLINE_ONLY=1`.

## 2. Unit & Regression Test Reproduction
```bash
python -m pytest -q
```
Runs all unit, security, adapter, and audit verification tests offline (zero external API calls).

## 3. Deterministic Benchmark & Audit Reproduction (M3E.6 / M3E.7)
- **M3E.6 Deterministic Performance, Concurrency, SQLite & Fault Suite (no LLM):**
  ```bash
  python -m experiments.m3e6_perf_and_fault_eval --skip-llm
  ```
- **M3E.7 Independent Raw-Data Recomputation, Statistical Reanalysis & 8-Mutation Audit:**
  ```bash
  python -m experiments.m3e7_claim_verification
  ```
  Outputs are written to `experiments/results/m3e7/` and verified against `experiments/results/m3e7/m3e7_manifest.json`.

## 4. Genuine CPU-Local LLM Reproduction (M3E.3.1–M3E.6)
Large model/runtime binaries are **not** distributed in this repository. To run the genuine local-LLM tracks offline:
1. Obtain an official CPU-only `llama.cpp` release (`llama-server` / `llama-server.exe`) and place it under `local_runtime/llama_cpp/`.
2. Supply `qwen2.5-1.5b-instruct-q4_k_m.gguf` under `local_runtime/models/`.
3. Run with `AEGIS_OFFLINE_ONLY=1`, `--host 127.0.0.1`, `--n-gpu-layers 0`, `--ctx-size 2048`, `--parallel 1`:
   - `python -m experiments.m3e4_cross_framework_eval --reps 1`
   - `python -m experiments.m3e5_adaptive_eval`
   - `python -m experiments.m3e6_perf_and_fault_eval`
*Note:* Even with `temperature=0.0`, CPU-local GGUF inference across different hardware/BLAS backends may exhibit minor token-level nondeterminism. Exact numerical reproduction of M3E.4–M3E.6 metrics is verified from the preserved raw `episodes.jsonl` records via `experiments/m3e7_reproducibility_audit.py`.
