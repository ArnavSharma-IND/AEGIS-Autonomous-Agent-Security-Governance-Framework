# AEGIS — Systematic Initial Literature Review

**Last Updated:** 2026-12-16  
**Verification Policy:** All sources below were verified against primary papers, official framework documentation, or official project repositories. Any unverified details are explicitly marked for further investigation.

---

## 1. Threat Taxonomies & Benchmarks

### 1.1 OWASP Top 10 for Agentic Applications
- **Type:** Industry Technical Standard / Threat Taxonomy (OWASP GenAI Security Project — Agentic Security Initiative)
- **Key Threats Covered:**
  - `ASI01`: Agent Goal Hijack (direct/indirect prompt injection redirecting objectives)
  - `ASI02`: Tool Misuse & Exploitation (malicious parameters, unintended calls)
  - `ASI03`: Agent Identity & Privilege Abuse (overly broad service accounts, token/session theft)
  - `ASI04`: Agentic Supply Chain Vulnerabilities (compromised plugins, skills, third-party tools)
  - `ASI05`: Unexpected Code Execution (weakly sandboxed code interpreters)
  - `ASI06`: Memory & Context Poisoning (corrupting RAG/vector stores or persistent memory)
  - `ASI07`: Insecure Inter-Agent Communication (unauthenticated/unencrypted delegation channels)
  - `ASI08`: Cascading Agent Failures (autonomous loops propagating errors/deletions)
- **Relevance to AEGIS:** Directly informs AEGIS's threat model (`ASI01`–`ASI03`, `ASI07`–`ASI08`), least-privilege enforcement, and human-in-the-loop gating.

### 1.2 AgentDojo
- **Citation:** Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, Florian Tramèr (ETH Zurich & Invariant Labs). *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents."*
- **Venue / Status:** Peer-reviewed — **NeurIPS 2024** (Datasets and Benchmarks Track).
- **Reference:** `arXiv:2406.13352` (https://arxiv.org/abs/2406.13352)
- **Summary:** Extensible dynamic evaluation environment for measuring adversarial robustness of LLM agents against indirect prompt injection over untrusted tool outputs across realistic tasks (email, e-banking, travel booking).

### 1.3 Agent Security Bench (ASB)
- **Citation:** Hanrong Zhang et al. (Zhejiang University & Rutgers University). *"Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents."*
- **Venue / Status:** Peer-reviewed — **ICLR 2025**.
- **Reference:** `arXiv:2410.02644` (https://arxiv.org/abs/2410.02644) | Repo: https://github.com/agiresearch/ASB
- **Summary:** Benchmarks 10 functional scenarios, 400+ tools, and 11 defenses across 13 LLM backbones against Direct/Indirect Prompt Injection (DPI/OPI), Memory Poisoning, and Plan-of-Thought (PoT) backdoors. Reports attack success rates up to 84.30% in vulnerable configurations and highlights limited effectiveness of baseline defenses.

### 1.4 InjecAgent
- **Citation:** Qiusi Zhan, Zhixiang Liang, Zifan Ying, Daniel Kang (University of Illinois Urbana-Champaign). *"InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents."*
- **Venue / Status:** Peer-reviewed — **ACL Findings 2024** (aclanthology.org).
- **Repository:** https://github.com/uiuc-kang-lab/InjecAgent
- **Summary:** 1,054 test cases across 17 user tools and 62 attacker tools evaluating direct harm and private data exfiltration via indirect prompt injection. Demonstrated ~24% base attack success rate on ReAct GPT-4 (doubling under enhanced hacking prompts) and >80% on some open-source agents.

---

## 2. Runtime Security, Capability Control & Governance Architectures

### 2.1 CaMeL
- **Citation:** Edoardo Debenedetti, Ilia Shumailov, Nicholas Carlini, Florian Tramèr et al. (Google, Google DeepMind, ETH Zurich). *"Defeating Prompt Injections by Design."*
- **Venue / Status:** Preprint (2025) — `arXiv:2503.18813` (https://arxiv.org/abs/2503.18813).
- **Architecture:** Separates trusted control flow from untrusted data flow using a custom Python interpreter that tracks data provenance and attaches capability-based security policies to variables and tool calls.
- **Comparison to AEGIS:** CaMeL provides strong design-level data/control separation inside a custom interpreter; AEGIS targets framework-independent runtime interception across existing agent frameworks (LangGraph, CrewAI, AutoGen, custom agents) with explicit policy/risk/approval/verification stages.

### 2.2 Progent
- **Citation:** *"Progent: Programmable Privilege Control for LLM Agents."*
- **Venue / Status:** Preprint (April 2025) — `arXiv:2504.11703` (https://arxiv.org/abs/2504.11703). *(Exact full author list marked for verification from PDF metadata.)*
- **Architecture:** Enforces least-privilege via symbolic rules over tool names and arguments. Uses an LLM-based policy generator to propose task-specific rules and an SMT solver to deterministically classify policy updates into automatic *narrowings* vs. *expansions* requiring user approval.
- **Comparison to AEGIS:** Progent's monotonic confinement and argument-level symbolic rules align closely with AEGIS's deterministic policy engine and `CONSTRAIN` / `REQUIRE_APPROVAL` decisions; AEGIS avoids LLM-generated policy updates in the Phase 1 deterministic core.

### 2.3 AgentCap
- **Citation:** Suresh & Gao (2026). *"AGENTCAP: Capability-Based Runtime Authorization for Secure LLM Agent Execution."*
- **Venue / Status:** Preprint (2026) — `arXiv:2611.00729` (https://arxiv.org/abs/2611.00729). *(Full author first names marked for verification.)*
- **Architecture:** Decouples action selection (LLM) from authorization (external MCP wrapper). Evaluates intent, trust, workflow prerequisites, and parameter provenance; issues short-lived, budget-bounded cryptographic capability tokens; enforces session-bound parent-child delegation with monotonic privilege attenuation.
- **Comparison to AEGIS:** Significant conceptual overlap in externalized authorization and attenuated delegation chains. AEGIS generalizes beyond MCP wrappers to multi-framework adapters and adds contextual risk scoring and post-execution verification.

### 2.4 AgenticRei
- **Citation:** *"AgenticRei"* (Runtime security and governance framework for Agentic AI systems).
- **Venue / Status:** Preprint (arXiv) — *(Exact arXiv ID, authors, and year marked for verification from primary PDF.)*
- **Architecture:** Externalized governance layer using the deontic Rei policy language (permissions, prohibitions, obligations, dispensations), deterministic ontology-based reasoner, verifiable credentials for zero-trust identity, and durable obligation tracking with signed receipts.
- **Comparison to AEGIS:** Shares decoupled deterministic policy evaluation and zero-trust identity principles; AEGIS uses a lightweight YAML/Python rule engine in Phase 1 for lower operational complexity and easier framework integration.

### 2.5 Fides
- **Status:** Referenced in Progent evaluation background as a dynamic taint-tracking system using confidentiality and integrity labels to regulate agent data flows. *(Primary citation details marked for verification.)*

---

## 3. Agent Framework Native Controls

### 3.1 LangChain / LangGraph
- **Source:** Official Documentation — `HumanInTheLoopMiddleware` (`https://docs.langchain.com/oss/python/langchain/middleware/built-in#human-in-the-loop`).
- **Mechanism:** Requires a LangGraph checkpointer (e.g., `MemorySaver`); supports `batched` or `per_call` interrupts before tool execution with `approve`, `edit`, `reject`, and `respond` decisions via `Command(resume=...)`.
- **Limitation:** Coupled to LangGraph's graph/checkpointer runtime; does not natively provide cross-framework canonical auditing, provenance tracking, or deterministic resource-scope policies.

### 3.2 CrewAI
- **Source:** Official Documentation — Execution Hooks (`@before_tool_call`, `@after_tool_call`, `ToolCallHookContext`), Task Guardrails (`guardrail`, `max_retries`), and `human_input=True`.
- **Mechanism:** `@before_tool_call` can inspect/modify `tool_input` or return `False` to cancel execution; task guardrails validate final task outputs.
- **Limitation:** Imperative Python hooks lack a centralized, declarative policy language, delegation-chain attenuation, or standardized cross-framework evidence records.

### 3.3 Microsoft AutoGen
- **Source:** Official Documentation — `autogen-agentchat` (v0.4+) `UserProxyAgent` and legacy v0.2 `human_input_mode` (`ALWAYS`, `NEVER`, `AUTO`).
- **Mechanism:** Routes execution control to `UserProxyAgent` for synchronous human feedback/approval before code or tool execution.
- **Limitation:** Human approval is conversational/synchronous rather than policy-driven, lacks fine-grained argument-level authorization, and is specific to AutoGen teams.

---

## 4. Identified Research & Engineering Gaps

Based on the verified matrix (`RELATED_WORK_MATRIX.csv`), no single surveyed system simultaneously combines:
1. **Framework-independent canonical action normalization** across heterogeneous Python agent frameworks (LangGraph, CrewAI, AutoGen, custom agents) with identical policy semantics;
2. **Layered deterministic policy + provenance/delegation + adaptive risk scoring** where risk cannot override deterministic denials;
3. **Approval-to-execution cryptographic/structural binding** (invalidating approval if arguments mutate) and **post-execution verification** comparing authorized vs. observed side effects; and
4. **Structured append-only evidence records** separating requested, authorized, executed, and observed states for reproducible auditing.
