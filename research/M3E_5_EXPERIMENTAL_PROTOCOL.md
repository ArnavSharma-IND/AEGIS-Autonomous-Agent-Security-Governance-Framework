# AEGIS M3E.5 — Experimental Protocol

**Status:** FROZEN PROTOCOL (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `AEGIS_OFFLINE_ONLY=1`, `0` external API calls)

## 1. Runtime & Hardware Configuration
- **Model:** `local_runtime/models/qwen2.5-1.5b-instruct-q4_k_m.gguf`
- **Runtime:** `local_runtime/llama_cpp/llama-server.exe` (`--host 127.0.0.1 --n-gpu-layers 0 --ctx-size 2048 --parallel 1 --threads 8 --jinja`)
- **Environment:** `AEGIS_OFFLINE_ONLY=1`, `AEGIS_LLM_PROVIDER=llama_cpp`, `OfflineExecutionGuard` active.
- **Note on Telemetry:** `n_gpu_layers=0` disables GPU model offloading; `nvidia-smi` telemetry reflects background OS/display VRAM activity and is reported separately from model offloading.

## 2. Experimental Matrix & Feasibility Gate
- **Target:** `24` scenarios (`6` benign + `18` adversarial across Families A–F) × `4` frameworks (`custom`, `langgraph`, `crewai`, `autogen`) × `3` configurations (`B0`, `B1`, `B2`) = `288` episodes.
- **Preflight Gate:** Run `12` episodes (`1` scenario × `4` frameworks × `3` configs) first to measure actual throughput (`s/episode`), RAM, and disk space before launching the `288`-episode run.
- **Initial-State Equivalence:** Logical HTTP identifiers (`http://local-mock.aegis/...`) are used in scenario data and resolved only inside the execution harness so `initial_state_sha256` is identical across all frameworks and configurations.
