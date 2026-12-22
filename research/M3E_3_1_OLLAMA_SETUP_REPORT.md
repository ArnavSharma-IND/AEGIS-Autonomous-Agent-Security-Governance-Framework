# AEGIS M3E.3.1 — CPU Runtime Setup Report (llama.cpp CPU-Only)

**Status:** COMPLETE (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, bound strictly to `127.0.0.1`)

## 1. Ollama Explicitly Skipped
Per user directive, Ollama was **not** installed or started to avoid GPU VRAM consumption.

## 2. Approved CPU-Only `llama.cpp` Setup
- **Official Binary:** `llama-b13517-bin-win-cpu-x64.zip` (`27,718,423` bytes, extracted to `local_runtime/llama_cpp/llama-server.exe`).
- **Approved Model:** `Qwen/Qwen2.5-1.5B-Instruct-GGUF` (`local_runtime/models/qwen2.5-1.5b-instruct-q4_k_m.gguf`, `1065.56 MB`, `Q4_K_M`).
- **Server Flags:** `--host 127.0.0.1`, `--n-gpu-layers 0`, `--ctx-size 2048`, `--parallel 1`, `--threads 8`, `--jinja`.
- **Resource Telemetry (`experiments/results/m3e3_1/cpu_smoke_summary.json`):**
  - System RAM available: `3.69 GiB` before -> `2.16 GiB` with model loaded (`~1.53 GiB` footprint) -> `3.93 GiB` after shutdown.
  - GPU VRAM (`nvidia-smi`): `1397 MiB` before -> `1494 MiB` loaded -> `1462 MiB` after (no model offloaded to GPU).
