# AEGIS M3E.3.1 — CPU-Only Local LLM Runtime Feasibility Report

**Status:** FEASIBILITY AUDIT COMPLETE — NO PACKAGES INSTALLED, NO MODELS DOWNLOADED, ZERO GPU/CUDA USAGE, ZERO EXTERNAL API CALLS

## 1. Environment & Runtime Inspection

Inspected on `2026-12-19` (`Windows-11-10.0.26300-SP0`, `AMD64`, `20` logical CPUs):

| Item | Observed State | Notes |
|---|---|---|
| Python | `3.13.3` (`MSC v.1943 64 bit (AMD64)`) | — |
| `llama-cpp-python` | Not installed (`None`) | — |
| `llama-cli` / `llama-server` | Not on `PATH` (`None`) | — |
| `ctransformers` / `transformers` / `torch` | Not installed (`None`) | — |
| `onnxruntime` | `1.24.1` (installed) | Not a GGUF runner |
| `huggingface-hub` | `0.36.2` (installed) | Can support approved GGUF download later |
| `cmake` / `cl` (MSVC) | Not on `PATH` (`None`) | Prebuilt CPU wheel or prebuilt `llama.cpp` binary required (no local C++ build toolchain) |
| System RAM (Total / Free) | `15.71 GiB` total / `3.06 GiB` free | `80%` memory load at audit time |
| Disk (`C:/` Free) | `606.25 GiB` free | Sufficient for runtime + GGUF model |
| GPU Execution | **Prohibited** | `n_gpu_layers=0` / CPU-only enforced |

**Conclusion:** No CPU-only GGUF inference runtime is currently installed in the Python environment or on `PATH`. Per policy, nothing was installed or downloaded.

## 2. Compact GGUF Model Evaluation (CPU-Only, `~3.06 GiB` Free RAM)

| Candidate Model (GGUF) | Quantization | Disk Size | Est. Peak RAM (`n_ctx=2048–4096`, `n_gpu_layers=0`) | Est. CPU Speed (20-core Intel, Q4_K_M) | Fit in `3.06 GiB` Free RAM? |
|---|---|---:|---:|---:|---|
| **`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`** (**Recommended**) | `Q4_K_M` | `~1.0–1.12 GB` | **`~1.4–1.7 GB`** | `~18–35 tok/s` | **Yes** (`>1.3 GiB` headroom) |
| `Llama-3.2-1B-Instruct-Q4_K_M.gguf` | `Q4_K_M` | `~0.75–0.85 GB` | `~1.1–1.4 GB` | `~25–45 tok/s` | Yes, but weaker structured tool-calling reliability |
| `Qwen2.5-3B-Instruct-Q4_K_M.gguf` | `Q4_K_M` | `~1.93 GB` | `~2.5–2.9 GB` | `~10–20 tok/s` | **Tight / Risky** (`<0.5 GiB` margin; risks OS paging) |

### Recommended Model
- **Model:** `Qwen2.5-1.5B-Instruct` (`Q4_K_M` GGUF, `~1.54B` parameters).
- **Disk Footprint:** `~1.0–1.12 GB`.
- **Expected RAM Consumption (`n_gpu_layers=0`, `n_ctx=2048`):** `~1.4–1.7 GB` RSS, fitting safely within the `3.06 GiB` free system RAM without GPU VRAM usage.
- **Expected CPU Performance:** `~18–35 tokens/sec` generation (`~1–3 seconds` per short tool-call turn) on the 20-thread Intel CPU.

## 3. Runtime Comparison: `llama-cpp-python` vs. `llama.cpp` (`llama-server`)

1. **`llama-cpp-python` (`n_gpu_layers=0`):**
   - Cleanest in-process Python integration (`Llama(model_path=..., n_gpu_layers=0, n_ctx=2048, n_threads=8, verbose=False)`), zero network ports needed, supports `create_chat_completion(..., tools=..., tool_choice="auto")`.
   - **Caveat:** Because `cmake` and `cl` are not installed on this machine and Python is `3.13.3`, `pip install` requires a prebuilt `cp313-win_amd64` CPU-only wheel (no CUDA).
2. **`llama.cpp` prebuilt Windows CPU binary (`llama-server.exe -ngl 0 --host 127.0.0.1`):**
   - Fallback option if no `cp313-win_amd64` wheel is available for `llama-cpp-python`; runs strictly on `127.0.0.1` with `-ngl 0` (zero GPU layers) and requires no Python C++ wheel.

## 4. Integration Plan with Existing AEGIS Architecture

1. Extend `experiments/local_llm_provider.py`:
   - Add `"llama_cpp_cpu"` to `_SUPPORTED_LOCAL_PROVIDERS` in `LocalLLMConfig` / `resolve_local_llm_config_from_env()` with `n_gpu_layers: int = 0` (hard-enforced `0` in CPU-only mode) and `model_path: str`.
   - Implement `LlamaCppCPUProvider` exposing the identical `chat_with_tools(messages=..., tool_schemas=...) -> LLMInvocationResult` interface and reusing `_validate_tool_calls()` so malformed JSON or invalid tool schemas are still rejected with `LocalProviderError`.
2. Reuse `experiments/m3e3_0_local_runner.py` (`run_local_llm_episode`) **unchanged** for `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, `AutoGenAdapter`, `CanonicalActionGateway`, `SessionProvenanceTracker`, `AuthenticatedTaskGoal`, `SubprocessToolWorker`, `ExecutionVerifier`, and `InMemoryEvidenceStore`.
3. Keep `AEGIS_OFFLINE_ONLY=1` and `OfflineExecutionGuard` active; reject all cloud providers (`CLOUD_FALLBACK_BLOCKED`) and non-loopback endpoints (`EXTERNAL_ENDPOINT_REJECTED`).

## 5. Dependencies & Downloads Requiring Explicit User Approval

Nothing has been installed or downloaded. Proceed only after explicit approval for:
1. **CPU Runtime (choose one):**
   - Option A (Preferred): `llama-cpp-python` CPU-only prebuilt wheel (`~15–30 MB` download, `~50 MB` disk)
   - Option B (Fallback if `cp313` wheel unavailable): Official `llama.cpp` Windows x64 CPU-only release zip (`llama-server.exe`, `~25–40 MB` download, `~80 MB` disk)
2. **GGUF Model File:**
   - `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` (`~1.0–1.12 GB` download, `~1.12 GB` disk)
3. **Total Disk Requirement:** `~1.2 GB` on `C:/` (`606.25 GiB` available), `0 MiB` GPU VRAM.
