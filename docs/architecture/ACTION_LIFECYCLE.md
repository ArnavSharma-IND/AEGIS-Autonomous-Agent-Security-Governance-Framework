# Canonical Action Lifecycle

```mermaid
sequenceDiagram
    participant F as Framework Adapter
    participant G as CanonicalActionGateway
    participant E as EvidenceRecorder
    participant W as SubprocessToolWorker
    F->>G: process_action(ActionEnvelope)
    G->>G: 1. Normalize & Authenticate Principal
    G->>E: 2. Record REQUESTED
    G->>G: 3. Provenance, Delegation, GoalGuard, Policy
    G->>G: 4. Risk & Approval verify_and_consume
    G->>E: 5. Record DECISION
    G->>W: 6. Dispatch HMAC-signed request (anonymous pipe secret)
    W-->>G: 7. WorkerExecutionResponse
    G->>G: 8. ExecutionVerifier post-state check
    G->>E: 9. Record EXECUTED & RESULT
```
