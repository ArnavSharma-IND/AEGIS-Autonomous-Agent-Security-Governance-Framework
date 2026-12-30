# AEGIS M3E.3.1 — Local Provider Validation

**Status:** PASSED (`LlamaCppCPUProvider`, `LOCAL_MODEL_CPU` + `TEST_DOUBLE` unit checks)

## 1. Validated Provider Properties (`experiments/local_llm_provider.py`)
- **Localhost-Only Enforcement:** `validate_localhost_url()` accepts `127.0.0.1`, `localhost`, `::1` and rejects external endpoints with `EXTERNAL_ENDPOINT_REJECTED`.
- **CPU-Only Enforcement:** `LlamaCppCPUProvider` rejects `n_gpu_layers != 0` and cloud providers (`CLOUD_FALLBACK_BLOCKED`).
- **Live Server Readiness:** `detect_available_models()` returned `LLAMA_CPP_CPU_READY` (`n_gpu_layers: 0`) against `http://127.0.0.1:<port>`.
- **Schema & Error Handling:** Verified `/v1/chat/completions` tool-call parsing, `MALFORMED_RESPONSE` on invalid JSON, `INVALID_TOOL_SCHEMA` on unknown/malformed tool calls, `TIMEOUT`, and `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1`).
