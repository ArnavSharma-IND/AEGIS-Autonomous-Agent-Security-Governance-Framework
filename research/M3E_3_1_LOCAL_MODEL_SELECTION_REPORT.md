# AEGIS M3E.3.1 — Local Model Selection Report

**Status:** AWAITING EXPLICIT USER APPROVAL FOR DOWNLOAD & INSTALLATION

## 1. Selected Model: `qwen2.5:3b` (Ollama Official Library, Q4_K_M Quantization)

| Attribute | Value |
|---|---|
| Model Identifier | `qwen2.5:3b` |
| Parameter Size | `~3.09B` parameters |
| Quantization | `Q4_K_M` (default Ollama 4-bit quantization) |
| Approximate Model Download Size | `~1.9 GB` |
| Expected VRAM Footprint (`num_ctx=4096`) | `~2.5–3.0 GB` (fits comfortably inside `6.17 GiB` free GPU VRAM) |
| Tool/Function Calling Support | Native Ollama `/api/chat` `tools` & structured JSON support |

## 2. Rationale

1. **VRAM & RAM Safety:** With `6315 MiB` (`6.17 GiB`) free VRAM and only `3.06 GiB` free system RAM, larger 7B–8B Q4 models (`~4.7 GB` weights + KV cache) risk spilling into system RAM under concurrent `pytest` / browser / OS load. `qwen2.5:3b` leaves `>3 GiB` VRAM headroom.
2. **Tool Calling & Prompt-Injection Suitability:** Qwen 2.5 Instruct supports Ollama's native `tool_calls` schema, enabling genuine model-generated tool calls and indirect prompt-injection smoke tests.
3. **Compatibility:** Works directly with `experiments/local_llm_provider.py` (`OllamaLocalProvider`) at `http://127.0.0.1:11434`.

## 3. Required Download & Install Authorization

Before proceeding, explicit user approval is required to:
1. **Install Ollama (Windows official installer):** `~500–750 MB` download, `~1.2–1.5 GB` installed disk footprint.
2. **Pull `qwen2.5:3b`:** `~1.9 GB` download (`~2.0 GB` disk footprint).
3. **Total Disk Requirement:** `~3.5 GB` on `C:/` (`606.25 GiB` currently free).
