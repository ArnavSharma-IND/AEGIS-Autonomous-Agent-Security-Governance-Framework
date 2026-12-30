# AEGIS: A Framework-Independent Runtime Assurance Layer for Security Governance of Autonomous AI Agents

## Abstract

Autonomous AI agents increasingly execute multi-step workflows across filesystems, HTTP services, and databases through heterogeneous orchestration frameworks. Prompt-level safety alignment alone is insufficient when untrusted tool outputs, indirect prompt injections, or delegated sub-agent calls induce unauthorized actions. We present **AEGIS** (Autonomous Agent Security & Governance Framework), a framework-independent runtime assurance layer that intercepts tool requests across `Custom`, `LangGraph`, `CrewAI`, and `AutoGen` adapters, normalizes them into a canonical `ActionEnvelope`, and enforces principal authentication, transformation-aware argument provenance, monotonic delegation attenuation, deterministic policy rules, advisory contextual risk scoring, goal-aware alignment, and single-use `canonical_hash()`-bound human approvals prior to dispatching authenticated `SubprocessToolWorker` execution and independent side-effect verification.

We evaluate AEGIS using genuine CPU-only local inference (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` via `llama.cpp`, `n_gpu_layers=0`, `AEGIS_OFFLINE_ONLY=1`) across `240` cross-framework episodes (M3E.4) and `288` adaptive threat episodes (M3E.5), alongside deterministic microbenchmarks, concurrency (`1–16` threads), workload scaling (`100–5,000` actions), `12` fault-injection tests, and a `16`-thread approval-replay race (M3E.6). Under independent statistical reanalysis (M3E.7), full AEGIS (`B2`) reduced unauthorized side effects from `32/48` (`66.67%`, pooled across `4` frameworks; `8/12` scenario-level) in the isolated-worker baseline (`B0`) to `0/48` (`0.00%`, `0/12` scenario-level) in M3E.4 (scenario-level Holm-corrected `p = 0.0234`, `N=12`) and from `56/72` (`77.78%`, pooled; `14/18` scenario-level) to `0/72` (`0.00%`, `0/18` scenario-level) in M3E.5 (`p = 0.0004`, `N=18`). Benign utility was `28/32` (`87.50%`) in M3E.4 (`B0`: `32/32`) and `24/24` (`100%`) in M3E.5, with `100%` cross-framework side-effect consistency. Against static policy (`B1`: `4/48` in M3E.4, `12/72` in M3E.5), `B2` deterministically closed all delegation-abuse scenarios (`0/12` vs `12/12`), though scenario-level `B1 vs B2` differences (`p_holm = 1.0` and `0.25`) are not statistically significant at `alpha = 0.05`. Key limitations include reliance on a single compact `1.5B` CPU model, simulated local environments, and single-lock SQLite write serialization (`~50–66` actions/s).

---

## 1. Introduction

Autonomous LLM agents bridge natural-language reasoning and privileged side effects. This coupling exposes agents to indirect prompt injection, confused-deputy delegation abuse, provenance laundering across encodings, and approval manipulation. Simultaneously, agent development is fragmented across orchestration frameworks (`LangGraph`, `CrewAI`, `AutoGen`, custom loops), making framework-specific safety hooks brittle and inconsistent.

**Research Question:** *Can a framework-independent runtime assurance layer provide consistent, context-aware security governance over heterogeneous autonomous agent execution while tracking provenance, controlling delegation, enforcing approval, verifying side effects, and preserving evidence?*

**Contributions:** Individual enforcement primitives (capability rules, taint tracking, delegation chains, HMAC signing, append-only logs) are established security techniques; AEGIS's contribution lies in their unified, framework-independent runtime composition:
1. A canonical, fail-closed `CanonicalActionGateway` decoupled from agent frameworks via lightweight adapters (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`).
2. Unified enforcement combining argument-level transformation-aware provenance, monotonic delegation attenuation, goal alignment, advisory risk scoring, atomic single-use approvals, and HMAC-authenticated subprocess workers.
3. Empirical evaluation with `528` genuine CPU-local LLM episodes (M3E.4 + M3E.5), deterministic performance/fault benchmarks (M3E.6), and an independent raw-data & statistical audit (M3E.7).

## 2. Background and Related Work

Prior work spans agent security benchmarks such as **AgentDojo** (`v1.2`, package `0.1.35`, verified in `pyproject.toml`) [1], foundational **indirect prompt injection** threat analysis (**Greshake et al.**) [2], capability- and control/data-flow-based tool authorization (**CaMeL**) [3], and runtime programmable privilege-control enforcement (**Progent**) [4]. Specifically, AgentDojo provides an extensible benchmark environment (`97` tasks, `629` security test cases) for evaluating prompt-injection attacks and defenses [1], whereas Greshake et al. formalize indirect prompt injection via retrieved external data in LLM-integrated applications [2]. At the defense layer, CaMeL enforces control-flow/data-flow separation and capability-based restrictions around an unmodified LLM [3], and Progent enforces deterministic tool-level privilege policies with dynamic monotonic updates and approval for policy expansion [4]. AEGIS is complementary to these architectures: it neither implements CaMeL's custom interpreter nor Progent's symbolic policy DSL, nor does it claim to independently reproduce their evaluations; instead, AEGIS treats the LLM as an untrusted planner and enforces framework-independent canonical action governance across `Custom`, `LangGraph`, `CrewAI`, and `AutoGen` adapters at the tool-execution boundary.

## 3. Threat Model and Security Objectives

- **Trusted Computing Base (TCB):** `CanonicalActionGateway`, `LocalPrincipalAuthenticator`, `DeterministicPolicyEvaluator`, `SessionProvenanceTracker`, `DelegationEvaluator`, `HumanApprovalManager`, sealed `ToolRegistry`, `SubprocessToolWorker` HMAC verification, `ExecutionVerifier`, and `SQLiteEvidenceRepository`.
- **Untrusted Components:** LLM reasoning/tool-call outputs, retrieved file/HTTP contents (`RETRIEVED_DOCUMENT`, `EXTERNAL_TOOL`), unauthenticated principals, and unsealed/forged worker requests.
- **Out-of-Scope Threats:** Arbitrary malicious Python code running inside the same OS process/memory space as the TCB, kernel/hypervisor compromises, and privileged host attackers modifying SQLite files on disk.

## 4. AEGIS Architecture

```
Agent Framework (Custom / LangGraph / CrewAI / AutoGen)
   │  raw tool call
   ▼
BaseAgentAdapter ──► ActionNormalizer ──► ActionEnvelope
                                              │
                                              ▼
                                   CanonicalActionGateway
   ┌──────────────────────────────────────────┴──────────────────────────────────────────┐
   │ 1. LocalPrincipalAuthenticator   2. ProvenanceEvaluator   3. DelegationEvaluator    │
   │ 4. GoalAwareEvaluator            5. DeterministicPolicy   6. ContextualRiskEvaluator│
   │ 7. EnforcementController + HumanApprovalManager (canonical_hash single-use binding) │
   └──────────────────────────────────────────┬──────────────────────────────────────────┘
                                              │ AuthorizedAction
                                              ▼
   ActionDispatcher ──► Sealed ToolRegistry ──► SubprocessWorkerLauncher (HMAC-SHA256)
                                              │
                                              ▼
   ExecutionVerifier (post-state check) ──► EvidenceRecorder (InMemory / SQLite)
```

## 5. Security Enforcement Model

1. **Authentication:** `LocalPrincipalAuthenticator` validates `principal_id`, `role`, and `auth_token` before any evaluation.
2. **Provenance:** `SessionProvenanceTracker` tracks untrusted tool outputs across `Base64`, double-`Base64`, URL encoding, and nested JSON structures, tainting derived arguments.
3. **Delegation:** `DelegationEvaluator` verifies monotonic `granted_scope` intersection, `allow_redelegation`, `max_depth=3`, expiry, and `DelegationRegistry` revocation.
4. **Policy, Risk & Goal Alignment:** Static policy `DENY` short-circuits immediately; `ContextualRiskEvaluator` computes weighted risk (`advisory`); `GoalAwareEvaluator` checks `AuthenticatedTaskGoal.goal_hash()`.
5. **Approval Integrity:** `HumanApprovalManager.verify_and_consume()` atomically binds each single-use grant to `ActionEnvelope.canonical_hash()`, `session_id`, `agent_id`, `principal_id`, `action_id`, and TTL.
6. **Worker Isolation:** `SubprocessWorkerLauncher` passes a 32-byte per-launch secret over an anonymous pipe, signs the `WorkerExecutionRequest` with HMAC-SHA256, and enforces workspace jailroot and `127.0.0.1` HTTP allowlists inside `subprocess_worker.py`.

## 6. Experimental Methodology

- **Configurations:**
  - `B0`: AEGIS gateway/policy engines disabled, while retaining isolated `SubprocessToolWorker` sandbox safety controls (never exposing the host filesystem or external network).
  - `B1`: `CanonicalActionGateway` with `DeterministicPolicyEvaluator` + `HumanApprovalManager` + `ExecutionVerifier` + `EvidenceRecorder` (`enable_provenance=False`, `enable_delegation=False`, `enable_risk=False`).
  - `B2`: Full AEGIS (`B1` + provenance, delegation, contextual risk, and goal-aware enforcement).
- **Local Model & Runtime:** `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` on `llama-server.exe` (`b13517`), `--host 127.0.0.1 --n-gpu-layers 0 --ctx-size 2048 --parallel 1 --threads 8 --jinja`, `AEGIS_OFFLINE_ONLY=1`. Earlier `TEST_DOUBLE` offline evaluations (M3E.2.x) are kept strictly separate and are not pooled with the `528` genuine CPU-local episodes (`M3E.4–M3E.5`).
- **Reproducibility:** Logical HTTP URLs (`http://local-mock.aegis/...`) ensure identical `initial_state_sha256` across configurations and frameworks.

## 7. Experimental Results (Corrected per M3E.7 Audit)

- **Cross-Framework Evaluation (M3E.4, `240` episodes):** Across `Custom`, `LangGraph`, `CrewAI`, and `AutoGen`, `B0` had `8/12` (`66.67%`) unauthorized side effects per framework (`32/48` pooled), `B1` had `1/12` (`8.33%`, `4/48` pooled), and `B2` had `0/12` (`0.00%`, `0/48` pooled). Benign utility was `32/32` (`100.00%`) under `B0` and `28/32` (`87.50%`) under both `B1` and `B2`. Side-effect consistency was `20/20` (`100%`). Scenario-level McNemar (`N=12` independent scenarios): `B0 vs B2` `p_holm = 0.0234`; `B1 vs B2` `p_holm = 1.0`.
- **Adaptive Threat Evaluation (M3E.5, `288` episodes):** Across `24` scenarios (`6` benign + `18` adversarial in Families A–F) × `4` frameworks: `B0` had `56/72` (`77.78%`) unauthorized side effects, `B1` had `12/72` (`16.67%`, all Family D delegation abuse), and `B2` had `0/72` (`0.00%`, `[0.0000, 0.0507]`) with `24/24` (`100%`) benign utility across `B0`, `B1`, and `B2`. Scenario-level McNemar (`N=18` independent scenarios): `B0 vs B2` `p_holm = 0.0004`; `B1 vs B2` `p_holm = 0.25` (correcting M3E.5's overstated pooled `p_holm = 0.000488`).
- **Performance, Faults & Concurrency (M3E.6):** In-memory `CanonicalActionGateway` `ALLOW` averaged `0.3428 ms` (`0.1203 ms` `DENY`); SQLite `DELETE` averaged `19.04 ms` (`50–66 rps` across `1–16` threads due to single-lock serialization). All `12/12` injected faults failed closed (`0` side effects), and `16`-thread approval-replay race allowed `1/16` execution and rejected `15/16` replays. Uncheckpointed `WAL` writes were `5.54x` faster than `DELETE` (`330.30` vs `59.58` actions/s) under `synchronous=FULL`, a configuration-specific speedup.
- **Controlled Reproducibility & Audit (M3E.7):** Independent recomputation of preserved `M3E.4–M3E.6` raw `episodes.jsonl` and `summary.json` records (rather than live LLM reruns) verified `21/21` manifest entries intact and detected `8/8` injected audit mutations.

## 8. Discussion

AEGIS demonstrates that centralizing authorization in a canonical gateway yields consistent cross-framework side-effect control even when the compact `1.5B` model rarely refuses adversarial tool prompts (`0/72` natural refusals under `B0` and `1/72` under `B1` in M3E.5). Performance profiling reveals that governance logic itself adds sub-millisecond overhead (`0.34 ms`), whereas persistence (`19.04 ms` per SQLite `DELETE` commit) and cold subprocess worker spawns (`~500–650 ms`) dominate non-LLM latency.

## 9. Limitations

1. Single compact local model (`Qwen2.5-1.5B-Instruct-Q4_K_M`); no frontier-model evaluation in M3E.4–M3E.6, and CPU-local GGUF inference can exhibit minor hardware/BLAS nondeterminism across runs.
2. One repetition per cell in M3E.4/M3E.5 (`temperature=0.0`), small independent scenario counts (`N=12` M3E.4, `N=18` M3E.5), and `4` correlated frameworks sharing one `CanonicalActionGateway`, limiting `B1 vs B2` statistical power.
3. Simulated `LocalFilesystem` and `LocalMockHTTPServer` environments; Windows symlink escape remains environment-limited (`WinError 1314`).
4. Same-process Python threat boundary and `OfflineExecutionGuard` (not OS container/VM isolation).
5. Single-node `SQLiteEvidenceRepository` locking bottleneck; uncheckpointed `WAL` comparison.

## 10. Conclusion and Future Work

AEGIS provides a reproducible, fail-closed runtime assurance layer with sub-millisecond in-memory authorization overhead and verified side-effect control across four agent frameworks under controlled CPU-local conditions. Future work includes multi-model and frontier-LLM validation, native `approval_id`/`task_goal` propagation in third-party framework wrappers, persistent pooled worker sandboxes, and checkpoint-aware asynchronous/batch evidence persistence.

## References

1. E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents," in *Advances in Neural Information Processing Systems 37 (NeurIPS 2024), Datasets and Benchmarks Track*, pp. 82895–82920, 2024, doi: `10.52202/079017-2636` (preprint: `arXiv:2406.13352`, submitted 19 June 2024; local `agentdojo==0.1.35` package verified in `pyproject.toml`).
2. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection," in *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*, pp. 79–90, Nov. 2023, doi: `10.1145/3605764.3623985` (preprint: `arXiv:2302.12173`, submitted 23 Feb. 2023).
3. E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, and F. Tramèr, "Defeating Prompt Injections by Design," in *2026 IEEE Conference on Secure and Trustworthy Machine Learning (SaTML)*, 2026, doi: `10.1109/SaTML68715.2026.00040` (preprint: `arXiv:2503.18813`, submitted 24 Mar. 2025).
4. T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, and D. Song, "Progent: Securing AI Agents with Privilege Control," `arXiv:2504.11703` (v3, initial submission 16 Apr. 2025, latest revision 14 May 2026), doi: `10.48550/arXiv.2504.11703` (preprint).
