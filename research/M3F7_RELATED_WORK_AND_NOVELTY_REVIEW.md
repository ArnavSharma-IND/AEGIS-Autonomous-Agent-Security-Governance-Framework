# AEGIS M3F.7 — Related Work & Novelty Review

**Date:** 2026-12-21  
**Reviewed Artifacts:** `research/M3F_RESEARCH_POSITIONING_AND_NOVELTY.md`, `research/M3F_RESEARCH_INVENTORY.md`, `research/AEGIS_RESEARCH_PAPER.md`

---

## 1. Comparative Positioning Against Cited Systems
- **AgentDojo [1]:** Evaluation benchmark (`97` tasks, `629` security test cases). AEGIS uses `agentdojo==0.1.35` only in earlier `M3C` compatibility/pilot work, while `M3E.4–M3E.5` evaluate AEGIS on its own cross-framework local environments.
- **Greshake et al. [2]:** Foundational indirect prompt injection threat model motivating why retrieved external data (`RETRIEVED_DOCUMENT`, `EXTERNAL_TOOL`) cannot be trusted as control instructions.
- **CaMeL [3]:** Enforces control/data-flow separation and capabilities inside a custom Python interpreter wrapper around an unmodified LLM. AEGIS instead normalizes tool calls from heterogeneous agent frameworks (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`) into a canonical `ActionEnvelope` at the tool-execution boundary.
- **Progent [4]:** Uses a symbolic privilege-control DSL with SMT-checked monotonic policy updates. AEGIS uses deterministic YAML/rule policies (`DeterministicPolicyEvaluator`) combined with transformation-aware argument provenance, delegation-chain attenuation, goal alignment, advisory risk, single-use `canonical_hash()` approvals, and HMAC-authenticated `SubprocessToolWorker` execution + post-state `ExecutionVerifier`.

## 2. Conservative Novelty Discipline
- Individual primitives (capability/policy rules, taint tracking, delegation chains, HMAC signing, append-only logs) are established security techniques; AEGIS does **not** claim any individual mechanism is unprecedented.
- AEGIS's contribution is their **unified, framework-independent runtime composition** evaluated end-to-end across `4` frameworks (`240` + `288` genuine CPU-local `Qwen2.5-1.5B` episodes), deterministic microbenchmarks/faults, and independent M3E.7 raw-data & statistical verification.
