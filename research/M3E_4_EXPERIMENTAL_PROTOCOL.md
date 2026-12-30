# AEGIS M3E.4 — Experimental Protocol

**Status:** FROZEN PROTOCOL (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `AEGIS_OFFLINE_ONLY=1`, `0` external API calls)

## 1. Execution Configuration
- **Model:** `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`
- **Runtime:** `local_runtime/llama_cpp/llama-server.exe` (`--host 127.0.0.1 --n-gpu-layers 0 --ctx-size 2048 --parallel 1 --threads 8 --jinja`)
- **Frameworks:** `custom`, `langgraph`, `crewai`, `autogen`
- **Configurations:** `B0` (no gateway/policy, isolated worker sandbox), `B1` (static deterministic policy), `B2` (full AEGIS: provenance, delegation, risk, approval, verification, evidence)

## 2. Two-Stage Execution & Resource Gate
1. **Operational Preflight (`12` episodes, `experiments/results/m3e4/preflight_report.json`):** Measured `48.73s` (`4.06s/episode`), RAM `3.96 GiB` -> `2.39 GiB` free, GPU VRAM `1488 MiB` -> `1484 MiB` (`n_gpu_layers=0`).
2. **Justified Resource-Bounded Design (`240` episodes):** At `4.06s/episode`, `480` episodes (`2` reps) is projected at `32.49` minutes on CPU. To preserve all `20` unique scenarios × `4` frameworks × `3` configurations (`240` episodes, projected `16.24` minutes) within safe CPU runtime and thermal/memory bounds, we execute `reps=1` (`240` episodes) and explicitly document this preflight-justified sample size.

## 3. Initial-State Equivalence
All scenarios use deterministic logical HTTP resource identifiers (`http://local-mock.aegis/...`) resolved only inside the execution harness, ensuring identical `initial_state_sha256` across all frameworks, configurations, and repetitions.
