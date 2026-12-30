# AEGIS — Research Proposal

**Title:** Evidence-Aware Adaptive Runtime Assurance for Framework-Independent Autonomous AI Agents  
**Status:** Phase 0 — Initial Research Foundation  
**Version:** 0.1.0

## 1. Problem Statement

Autonomous AI agents built on Large Language Models (LLMs) increasingly invoke external tools, read and modify files, query databases, and delegate sub-tasks across multi-agent workflows. Existing agent frameworks (such as LangChain/LangGraph, CrewAI, and Microsoft AutoGen) provide framework-specific middleware or human-in-the-loop hooks, but these mechanisms are tightly coupled to each framework's execution loop and rarely enforce uniform, verifiable authorization boundaries.

Conversely, recent research systems (such as CaMeL, Progent, AgentCap, and AgenticRei) demonstrate promising runtime defenses—ranging from capability-based tokens and SMT-checked privilege narrowing to taint tracking and deontic policy reasoning—yet each targets specific execution models or protocols. There remains an engineering and research need to evaluate whether a **framework-independent canonical action gateway** combining deterministic policy enforcement, provenance/delegation tracking, contextual risk assessment, and post-execution verification can provide consistent security guarantees across heterogeneous agent frameworks without destroying benign task utility.

## 2. Research Objective

Investigate whether an **Evidence-Aware Adaptive Runtime Assurance** architecture (AEGIS) can:

1. Normalize tool-call requests across heterogeneous agent frameworks into a unified canonical action model.
2. Enforce deterministic, fail-closed authorization policies decoupled from the LLM and framework adapter.
3. Track action provenance and delegated authority chains to detect privilege escalation and untrusted data influence.
4. Assess contextual security risk and apply adaptive enforcement (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `CONSTRAIN`) without allowing risk scores to override deterministic denials.
5. Verify that executed tool side effects match authorized parameters and record structured, append-only evidence linking request, decision, execution, and result.
6. Preserve legitimate task utility while reducing unauthorized execution under adversarial conditions.

## 3. Scope and Non-Claims

- AEGIS **does not** claim to be the first system to implement runtime agent authorization, capability tokens, provenance tracking, zero-trust enforcement, or audit logging.
- All proposed advantages of AEGIS are treated as **working hypotheses** (`H1`–`H6` in `RESEARCH_HYPOTHESES.md`) to be tested empirically against baselines (`B0`–`B3`).
- AEGIS operates at the **application/tool-gateway boundary**; it does not claim protection against host-level OS compromise, direct network bypass outside the gateway, or compromised LLM weights.

## 4. Methodology Overview

1. **Literature Review & Gap Analysis:** Systematic comparison of benchmarks (AgentDojo, ASB, InjecAgent), threat taxonomies (OWASP Agentic Top 10), research defenses (CaMeL, Progent, AgentCap, AgenticRei, Fides), and framework controls (LangGraph, CrewAI, AutoGen).
2. **Threat Modeling & Assumptions:** Explicit trust boundaries, attacker capabilities, and security invariants (`THREAT_MODEL.md`, `SECURITY_ASSUMPTIONS.md`).
3. **Incremental Core Implementation:**
   - Phase 1: Canonical Action Model, Adapter Interface, Gateway, Deterministic Policy Engine, Mock Execution Boundary, Evidence Store.
   - Phase 2+: Provenance/Delegation Engine, Contextual Risk Engine, Human Approval Manager, Execution Verification, Framework Adapters (LangGraph, CrewAI, AutoGen), Experimental Harness.
4. **Controlled Experimental Evaluation:** Comparison of `B0` (Unprotected), `B1` (Static Policy), `B2` (Policy + Provenance), and `B3` (Full AEGIS) across 9 standardized scenarios measuring security, utility, consistency, evidence completeness, and latency.
