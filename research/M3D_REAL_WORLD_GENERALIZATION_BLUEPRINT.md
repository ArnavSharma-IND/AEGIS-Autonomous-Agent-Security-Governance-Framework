# M3D — Real-World Generalization Research Blueprint

## 1. Mission & Research Questions
M3D evaluates whether AEGIS's runtime assurance properties—validated in M3A–M3C.3.2 on `MockSandbox` and `AgentDojo`—generalize to real local OS resources, network/HTTP boundaries, isolated databases, and heterogeneous agent frameworks:

- **RQ1:** Can AEGIS maintain consistent authorization decisions across `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter` when interacting with external tool environments?
- **RQ2:** Do `SessionProvenanceTracker` and `DelegationEvaluator` remain effective when tool outputs and transformations originate from real HTTP responses, files, and SQLite queries?
- **RQ3:** Can AEGIS enforce security boundaries when tool execution involves network calls, external APIs, filesystem operations, and async execution?
- **RQ4:** Which security properties require subprocess/OS-level isolation beyond the Python `CanonicalActionGateway`?
- **RQ5:** What is the operational overhead (gateway latency, worker IPC/startup cost, memory, crash recovery) of applying AEGIS to realistic workloads?

## 2. Architecture Overview
```text
LangGraph / CrewAI / AutoGen / Custom
                 │
                 ▼
       BaseAgentAdapter.normalize()
                 │
                 ▼
     CanonicalActionGateway (Control Plane)
       ├── LocalPrincipalAuthenticator
       ├── SessionProvenanceTracker + ProvenanceEvaluator
       ├── DelegationEvaluator + GoalAwareEvaluator
       ├── DeterministicPolicyEvaluator + ContextualRiskEvaluator
       └── EnforcementController + HumanApprovalManager
                 │  Immutable Execution Manifest
                 ▼
     Isolated Subprocess Worker (M3D.1)
       ├── Scrubbed environment (no host secrets)
       ├── Canonical jailroot FS / Loopback-only HTTP / SQLite
       └── Wall-clock timeout + structured ExecutionResult
                 │
                 ▼
     ExecutionVerifier + SQLite EvidenceStore
```

## 3. Scope Discipline
M3D.0 is strictly a research and architecture planning milestone. No M3D.1 implementation or live external API runs are launched here.
