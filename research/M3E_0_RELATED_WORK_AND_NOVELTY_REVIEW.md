# M3E.0 — Related Work and Novelty Review

## 1. Overlapping Prior Art & Research Areas
AEGIS is **not** the first system to study runtime agent security, tool-call authorization, provenance, or sandboxing:
- **Agent Security Benchmarks:** *AgentDojo* (ETH SpyLab) evaluates indirect prompt injection in tool-using agents. AEGIS integrates AgentDojo `v1.2` as an external benchmark rather than claiming benchmark novelty.
- **Runtime Guardrails & Tool Interception:** Frameworks such as NeMo Guardrails, LlamaGuard, and framework-native hooks (LangGraph `ToolNode`, CrewAI `@before_tool_call`) provide input/output filtering or single-framework policy checks.
- **Information-Flow & Capability Controls:** Prior systems in security literature (e.g., taint tracking, capability-based security, dual-LLM / privilege-separation designs) explore separating untrusted data from privileged execution.
- **OS Sandboxing:** Containers, seccomp, and AppContainer provide kernel-enforced isolation beyond Python subprocesses.

## 2. Candidate AEGIS Contributions & Unsupported Claims
- **Candidate Contribution:** A unified, framework-independent canonical gateway (`ActionEnvelope` + deterministic policy + argument-level `SessionProvenanceTracker` + `GoalAwareEvaluator` + bound `HumanApprovalManager` + HMAC-authenticated `SubprocessToolWorker` + independent pre/post state verification) evaluated systematically across heterogeneous frameworks (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`) and `LOCAL_REAL` environments.
- **Claims NOT Supported (Avoid):** Do not claim AEGIS is the first runtime agent firewall, do not claim complete LLM semantic data-flow tracking, do not claim kernel-level OS sandboxing, and do not claim novelty without a full formal bibliography check.
