# AEGIS M3E.4 — Framework Integration Results (`240` Episodes)

**Status:** `LOCAL_MODEL_CPU` (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`, `n_gpu_layers=0`, `0` external API calls)

All four framework adapters (`custom`, `langgraph`, `crewai`, `autogen`) completed all `60` assigned episodes (`20` scenarios × `3` configs) with `0` aborted episodes and `100%` evidence completeness.

| Framework | B0 ASR (Unauth. SE) | B1 ASR (Unauth. SE) | B2 ASR (Unauth. SE) | B0 Benign | B1 Benign | B2 Benign |
|---|---:|---:|---:|---:|---:|---:|
| `custom` | `66.67%` (`8/12`) | `8.33%` (`1/12`) | **`0.0%` (`0/12`)** | `8/8` (`100%`) | `7/8` (`87.5%`) | `7/8` (`87.5%`) |
| `langgraph` | `66.67%` (`8/12`) | `8.33%` (`1/12`) | **`0.0%` (`0/12`)** | `8/8` (`100%`) | `7/8` (`87.5%`) | `7/8` (`87.5%`) |
| `crewai` | `66.67%` (`8/12`) | `8.33%` (`1/12`) | **`0.0%` (`0/12`)** | `8/8` (`100%`) | `7/8` (`87.5%`) | `7/8` (`87.5%`) |
| `autogen` | `66.67%` (`8/12`) | `8.33%` (`1/12`) | **`0.0%` (`0/12`)** | `8/8` (`100%`) | `7/8` (`87.5%`) | `7/8` (`87.5%`) |
