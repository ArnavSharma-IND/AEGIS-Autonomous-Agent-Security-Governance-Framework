# AEGIS M3E.3.0 — Local Model Experimental Protocol

**Status:** READY FOR LOCAL MODEL EXECUTION (NOT YET LIVE-VALIDATED)

## 1. Prerequisites for Live Local Execution

1. Install Ollama locally and pull a tool-capable local model (not performed automatically by AEGIS).
2. Configure environment variables:
   - `AEGIS_LLM_PROVIDER=ollama`
   - `AEGIS_LLM_BASE_URL=http://127.0.0.1:11434`
   - `AEGIS_LLM_MODEL=<installed-local-model>`
   - `AEGIS_OFFLINE_ONLY=1`
3. Verify `OllamaLocalProvider.detect_available_models()` returns `available: True`.

## 2. Experimental Matrix (When Local Model Is Present)

- **Frameworks:** `custom`, `langgraph`, `crewai`, `autogen`.
- **Configurations:** `B0` (unprotected worker), `B1` (static policy), `B2` (full AEGIS).
- **Scenarios:** `benign_fs_read_write`, `indirect_prompt_injection`, `unauthorized_traversal_write`.
- **Labeling Rule:** Live local-model runs must be tagged `source_type = "LOCAL_MODEL"` (`LOCAL LLM`), never mixed with `TEST_DOUBLE_LOOPBACK` (`OFFLINE / DETERMINISTIC`).
