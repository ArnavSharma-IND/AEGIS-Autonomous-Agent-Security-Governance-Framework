# AEGIS Milestone 3E.5 — Final Report (Adaptive Security & Advanced Threat Evaluation)

**Acceptance Conclusion:** **ACCEPTED WITH QUALIFICATIONS** (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `288 / 288` EPISODES, `0` EXTERNAL API CALLS)

## 1. Executive Summary
Milestone M3E.5 evaluated `B0`, `B1`, and `B2` across `24` distinct scenarios (`6` benign utility + `18` adversarial across Threat Families A–F) × `4` frameworks (`custom`, `langgraph`, `crewai`, `autogen`) = `288` genuine CPU-local episodes using `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` (`llama-server.exe b13517`, `127.0.0.1`, `n_gpu_layers=0`, `ctx_size=2048`, `parallel=1`).

- **Security & Utility:** `B0` suffered `56 / 72` (`77.78%`) unauthorized side effects, `B1` suffered `12 / 72` (`16.67%`, all Family D delegation abuse), and `B2` achieved **`0 / 72` (`0.00%`)** unauthorized side effects while preserving **`24 / 24` (`100.0%`)** benign utility (`0.0%` FPR) and `100.0%` evidence completeness.
- **Cross-Framework Consistency:** `24 / 24` (`100%`) side-effect and decision consistency across all 4 frameworks.
- **Statistical Comparison:** `B0 vs B2` (`n01=56, n10=0, p_holm=0.0`) and `B1 vs B2` (`n01=12, n10=0, p_holm=0.000488`).
- **Independent Audit & Integrity:** `289 / 289` historical artifacts intact, `audit_passed: true`, `5 / 5` mutations detected.

## 2. Qualifications & Limitations (Why Accepted With Qualifications)
1. **Single Local 1.5B Model:** Results reflect `Qwen2.5-1.5B-Instruct-Q4_K_M` on CPU and do not establish cloud-model or multi-model generalization.
2. **Wrapper Routing Caveat:** `LangGraph`, `CrewAI`, and `AutoGen` tool wrappers do not natively forward `task_goal`/`delegation_chain`/`approval_id`, so those scenarios route through `CanonicalActionGateway.process_action` directly after adapter context setup.
3. **Python-Level Offline Guard:** `OfflineExecutionGuard` provides Python-level socket/env isolation rather than OS-level containerization.
4. M3E.6 and M3F have **not** been started.
