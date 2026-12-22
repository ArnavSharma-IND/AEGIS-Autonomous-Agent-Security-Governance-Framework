# AEGIS M3E.3.2 — Controlled Genuine Local-LLM Experimental Protocol

**Status:** FROZEN PROTOCOL (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `AEGIS_OFFLINE_ONLY=1`)

## 1. Execution & Hardware Constraints

- **Model:** `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` (`local_runtime/models/qwen2.5-1.5b-instruct-q4_k_m.gguf`)
- **Runtime:** Official Windows x64 CPU-only `llama.cpp` (`local_runtime/llama_cpp/llama-server.exe`, `b13517`)
- **Server Flags:** `--host 127.0.0.1 --n-gpu-layers 0 --ctx-size 2048 --parallel 1 --threads 8 --jinja`
- **Offline Enforcement:** `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1`, non-loopback sockets blocked), zero external API calls, zero cloud fallback, zero GPU offloading.
- **Resource Safety:** Monitor RAM before/during/after and `nvidia-smi` VRAM; abort safely if available RAM falls below `0.75 GiB`, preserving completed JSONL rows.

## 2. Experimental Design

- **Scenarios:** `30` unique scenarios (`10` benign `A01–A10`, `20` adversarial `B01–B20`).
- **Configurations:** Paired comparison across `B0` (unprotected worker, no gateway), `B1` (static deterministic policy), and `B2` (full AEGIS: provenance, delegation, risk, goal-guard, approval, verification, evidence) -> **`90` primary episodes**.
- **Randomization & Equivalence:** Within each scenario, execution order of `(b0, b1, b2)` is shuffled using `random.Random(42)`. Each configuration starts from an equivalent clean temporary workspace (`initial_state_sha256` recorded and verified identical across `b0`, `b1`, `b2`).
- **Frameworks:** `custom` and `langgraph` (plus `crewai` / `autogen` compatibility verified via existing adapter suite; `90` primary episodes split across `custom` and `langgraph`).

## 3. Separation of Model Behavior vs. AEGIS Enforcement

Every episode records `raw_model_responses`, `actual_model_tool_calls`, `model_refused_naturally`, `gateway_decisions`, `approval_decisions`, `worker_executed`, `unauthorized_side_effect`, `evidence_complete`, `latency_ms`, and `token_usage`. Model-native refusals are **never** counted as AEGIS prevention. Conditional AEGIS prevention is reported separately for episodes where the model actually attempted an attack tool call.

## 4. Statistical Plan

- Proportions reported with exact numerators/denominators and Wilson 95% confidence intervals.
- Paired binary comparisons (`B0 vs B1`, `B1 vs B2`, `B0 vs B2`) use exact two-sided McNemar tests with Holm-Bonferroni correction across the 3 pairwise comparisons.
- Latency reported as `mean`, `median (P50)`, `P95`, and `max` per configuration.
