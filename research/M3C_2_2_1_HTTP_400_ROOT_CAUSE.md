# AEGIS M3C.2.2.1 — HTTP 400 Root-Cause Investigation

## 1. Controlled Diagnostic Probes (`experiments/results/agentdojo/m3c2_2_1/http_400_diagnosis.json`)

| Probe | Payload | HTTP Status | Exact Non-Secret Response |
|---|---|---:|---|
| `1_seed_only` | Minimal message + `seed=42` (no tools) | **400** | `Invalid JSON payload received. Unknown name "seed": Cannot find field.` (`INVALID_ARGUMENT`) |
| `2_ws_tools_no_seed` | All 24 raw AgentDojo Workspace tool schemas, **no `seed`** | **200 OK** | Request accepted and parsed |
| `3_ws_tools_with_seed` | All 24 raw AgentDojo Workspace tool schemas + `seed=42` | **400** | `Invalid JSON payload received. Unknown name "seed": Cannot find field.` (`INVALID_ARGUMENT`) |

## 2. Exact Root Cause

The `HTTP 400 Bad Request` across all 18 episodes in M3C.2.2 Phase 3 was caused **specifically by the `"seed": 42` request parameter** sent by `LLMBackedAgentRunner._call_openai_messages()` when `seed is not None`. Google's Gemini OpenAI-compatible Chat Completions endpoint (`https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`) rejects the `"seed"` field with `INVALID_ARGUMENT`, whereas all 24 Workspace tool schemas (`share_file` with `$defs`, 5 tools with `anyOf`, 6 tools with empty `properties`) were accepted (`200 OK`) when `seed` was omitted.
