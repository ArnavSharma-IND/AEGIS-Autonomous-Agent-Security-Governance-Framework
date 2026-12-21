# AEGIS M3F — Complete Research Inventory

**Status:** CONSOLIDATED (`M3A–M3E.7` Preserved; `28 / 28` Manifest Entries Intact)

## 1. Completed Milestones Summary

| Milestone | Scope | Key Artifacts | Status |
|---|---|---|---|
| `M3A–M3B.4.1` | Core gateway, deterministic engines, 4 framework adapters, consistency audit | `aegis/`, `experiments/results/cross_framework/` | Completed & preserved |
| `M3C.0–M3C.3.2` | AgentDojo integration, live Gemini pilot, red-team & registry/provenance fixes | `experiments/agentdojo/`, `experiments/results/agentdojo/` | Completed & preserved |
| `M3D.0–M3D.3` | `SubprocessToolWorker`, HMAC-SHA256 auth, FS/HTTP/SQLite environments | `aegis/execution/worker/`, `experiments/results/m3d*/` | Completed & preserved |
| `M3E.0–M3E.2.3` | Offline `TEST_DOUBLE` comparative eval (`B0/B1/B2`), latency & sensitivity | `experiments/results/m3e2_2/`, `m3e2_3/` | Completed (`OFFLINE / DETERMINISTIC`) |
| `M3E.3.0–M3E.3.1` | Localhost-only provider + CPU-only `llama.cpp` + `Qwen2.5-1.5B` 8-scenario smoke | `experiments/local_llm_provider.py`, `experiments/results/m3e3_1/` | Completed (`LOCAL_MODEL_CPU`) |
| `M3E.3.2–M3E.3.3` | `90`-episode local-LLM eval + `B02`/`A04`/`A10` remediation & `B0` clarification | `experiments/results/m3e3_2/`, `m3e3_3/` | Completed (`LOCAL_MODEL_CPU`) |
| `M3E.4` | Cross-framework local-LLM generalization (`240` episodes, `4` frameworks × `20` scenarios × `3` configs) | `experiments/results/m3e4/` | Completed (`LOCAL_MODEL_CPU`) |
| `M3E.5` | Adaptive security & 6 threat families (`288` episodes, `24` scenarios × `4` frameworks × `3` configs) | `experiments/results/m3e5/` | Accepted with qualifications |
| `M3E.6` | Microbenchmarks, concurrency (`1–16`), scaling (`100–5,000`), SQLite `DELETE`/`WAL`, `12` faults, `6` LLM checks | `experiments/results/m3e6/` | Accepted with qualifications |
| `M3E.7` | Independent raw-data recomputation, statistical reanalysis, `8` mutations, `12`-claim matrix | `experiments/results/m3e7/` | Accepted with qualifications |

## 2. Capability Classification
- **Implemented & Experimentally Evaluated (Controlled Local CPU):** `CanonicalActionGateway`, `ActionEnvelope`, `LocalPrincipalAuthenticator`, `SessionProvenanceTracker`, `DelegationEvaluator`, `ContextualRiskEvaluator`, `GoalAwareEvaluator`, `HumanApprovalManager`, `ToolRegistry.seal()`, `SubprocessToolWorker` (HMAC-SHA256), `ExecutionVerifier`, `SQLiteEvidenceRepository`, and `Custom`/`LangGraph`/`CrewAI`/`AutoGen` adapters.
- **Independently Verified from Raw Records (M3E.7):** `B0 vs B2` ASR reduction (`32/48 -> 0/48` M3E.4; `56/72 -> 0/72` M3E.5), `16`-thread approval-replay resistance (`1` exec / `15` rejections), `12/12` fail-closed fault handling, and `21/21` manifest integrity.
- **Unvalidated / Out-of-Scope:** Large-scale production deployment, multi-model/frontier-LLM generalization on M3E.4–M3E.6, OS-container/VM sandboxing, and multi-node distributed evidence storage.
