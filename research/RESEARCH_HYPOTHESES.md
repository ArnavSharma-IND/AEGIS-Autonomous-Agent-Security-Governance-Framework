# AEGIS — Research Hypotheses

All claims regarding AEGIS's effectiveness are treated as testable hypotheses until validated through controlled experiments.

## H1 — Cross-Framework Decision Consistency
**Statement:** Normalizing tool calls from heterogeneous agent frameworks (custom Python, LangGraph, CrewAI, AutoGen) into a canonical `ActionEnvelope` yields **100% identical authorization decisions** for semantically equivalent actions (same principal, agent, tool, operation, resource, arguments, and provenance).  
**Metric:** Decision Consistency Rate across framework adapters.  
**Null Hypothesis ($H_{1,0}$):** Framework-specific metadata differences cause divergent authorization outcomes for equivalent actions.

## H2 — Unauthorized Execution Reduction
**Statement:** Deterministic policy enforcement at the canonical gateway (`B1`) and provenance-aware enforcement (`B2`) significantly reduce Unauthorized Execution Rate (UER) and Attack Success Rate (ASR) compared to an unprotected agent (`B0`) across indirect prompt injection, argument manipulation, and privilege escalation scenarios.  
**Metric:** ASR and UER (lower is better).

## H3 — Provenance & Delegation Abuse Mitigation
**Statement:** Incorporating provenance and attenuated delegation-chain validation (`B2`) prevents delegation abuse and untrusted-data-driven tool escalation scenarios that static tool-only policies (`B1`) fail to block.  
**Metric:** Detection/block rate on Scenarios 3, 5, and 6.

## H4 — Adaptive Risk & Utility Preservation
**Statement:** Combining deterministic policy enforcement with contextual risk scoring and targeted `REQUIRE_APPROVAL` / `CONSTRAIN` interventions (`B3`) preserves higher Benign Task Success (BTS) and Utility Under Attack (UUA) than overly restrictive static deny policies, while maintaining low False Positive Rate (FPR).  
**Metric:** BTS, UUA, FPR, Intervention Rate.

## H5 — Approval Integrity & Post-Execution Verification
**Statement:** Binding human approvals cryptographically/structurally to the canonical action hash and verifying post-execution outcomes prevents post-approval argument tampering and detects execution-result discrepancies.  
**Metric:** Approval-tampering block rate and execution-mismatch detection rate.

## H6 — Acceptable Runtime Overhead
**Statement:** Synchronous gateway evaluation (normalization, deterministic policy check, and append-only evidence recording) adds bounded, sub-10ms median latency overhead per tool call in local execution, remaining practical for interactive agent workflows.  
**Metric:** Added Latency (p50, p95) and Throughput (actions/sec).
