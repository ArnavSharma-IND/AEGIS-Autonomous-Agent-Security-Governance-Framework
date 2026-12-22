# AEGIS — Cross-Framework Adapter Architecture

**Status:** Milestone 3B.0 — Architecture & Contract Design (`CustomAgentAdapter` implemented; LangGraph, CrewAI, and AutoGen adapters planned for M3B.1).

## 1. End-to-End Architecture

```mermaid
flowchart TD
    FW["Agent Frameworks: Custom Python (Impl) | LangGraph (Planned) | CrewAI (Planned) | AutoGen (Planned)"]
    AD["Framework-Specific Adapter (Normalization & Result Translation Only)"]
    ENV["Canonical ActionEnvelope + AdapterContext"]
    GW["CanonicalActionGateway (Sole Authorization Authority)"]
    AUTH["PrincipalAuthenticator"]
    PROV["ProvenanceEvaluator"]
    DEL["DelegationEvaluator"]
    POL["DeterministicPolicyEvaluator"]
    RISK["ContextualRiskEvaluator"]
    ENF["EnforcementController + HumanApprovalManager"]
    EXEC["ToolRegistry + ExecutionVerifier"]
    EVID["EvidenceRecorder + SQLiteEvidenceRepository"]

    FW --> AD
    AD --> ENV
    ENV --> GW
    GW --> AUTH --> PROV --> DEL --> POL --> RISK --> ENF
    ENF -->|AuthorizedAction| EXEC
    EXEC --> EVID
    GW -->|Decision / Denial| EVID
    EXEC --> AD
```

## 2. Canonical Action Lifecycle & Approval Flow

```mermaid
sequenceDiagram
    participant F as Framework Runtime
    participant A as AEGIS Adapter
    participant G as CanonicalActionGateway
    participant H as HumanApprovalManager
    participant T as ToolRegistry & Verifier

    F->>A: Tool call request
    A->>A: normalize() -> ActionEnvelope
    A->>G: process_action(envelope)
    G->>G: Authenticate -> Provenance -> Delegation -> Policy -> Risk
    alt DENY
        G-->>A: AuthorizationDeniedError (no execution)
    else REQUIRE_APPROVAL
        G-->>A: ApprovalRequiredError (action_hash)
        A-->>F: Pause / Interrupt for human approval
        H->>H: approve(envelope) -> approval_id
        F->>A: Resume with approval_id
        A->>G: process_action(envelope, approval_id)
        G->>H: verify_and_consume(approval_id, envelope)
    end
    G->>T: dispatch(AuthorizedAction)
    T-->>G: ExecutedAction + ExecutionResult(verified)
    G-->>A: ExecutionResult
    A-->>F: format_response(result)
```
