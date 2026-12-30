# AEGIS — System Architecture

## 1. Architectural Overview

AEGIS is a framework-independent runtime security and governance layer positioned between autonomous AI agent frameworks and their tool execution environments.

```text
+-------------------------------------------------------------------+
|                        AGENT FRAMEWORKS                           |
|   [Custom Python]   [LangChain/LangGraph]   [CrewAI]   [AutoGen]  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                     FRAMEWORK ADAPTER LAYER                       |
|   Translates framework tool calls -> Canonical ActionEnvelope     |
|   (Contains ZERO authorization or policy logic)                   |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                     CANONICAL ACTION GATEWAY                      |
|  1. Schema Validation (ActionEnvelope)                            |
|  2. Principal Authentication (PrincipalAuthenticator)             |
|  3. Provenance & Taint Evaluation (ProvenanceEvaluator)           |
|  4. Delegation Attenuation & Revocation (DelegationEvaluator)     |
|  5. Deterministic Policy Engine (DENY short-circuit)              |
|  6. Contextual Risk Engine (Monotonic escalation only)            |
|  7. Enforcement Controller & Atomic Approval Binding              |
|  8. Evidence & Audit Recorder (Append-Only SQLite)                |
+---------------------------------+---------------------------------+
                                  |  (AuthorizedAction only)
                                  v
+-------------------------------------------------------------------+
|                   CONTROLLED EXECUTION BOUNDARY                   |
|   Tool Registry | Mock/Sandboxed Tools | Execution Verification   |
+-------------------------------------------------------------------+
```

## 2. Core Data Separation

AEGIS strictly separates four lifecycle stages as distinct immutable/typed models:
1. **`ActionEnvelope` (Requested):** What the agent/adapter asked to do.
2. **`AuthorizedAction` (Authorized):** What the gateway permitted (including any explicit `CONSTRAIN` bounds and approval token/hash), distinct from the raw request.
3. **`ExecutedAction` (Executed):** Record of the actual invocation dispatched at the execution boundary.
4. **`ExecutionResult` (Observed):** Structured outcome, status, output summary, and verification status.

## 3. Architectural Decisions (Phase 1)

- **Pydantic v2 Models:** Chosen for strict runtime validation, explicit enums, immutable-friendly schemas, and JSON serialization.
- **Deterministic YAML/Python Policy Engine:** Chosen over LLM-based guardrails or heavy ontology reasoners for Phase 1 to guarantee reproducibility, zero-LLM-dependency, and sub-millisecond evaluation.
- **SQLite Append-Only Evidence Store:** Chosen for zero-dependency local reproducibility; designed behind a repository interface so PostgreSQL can be swapped in later.
- **Fail-Closed Gateway:** Any validation error, unknown tool, missing identity, or adapter exception halts execution before reaching `ToolRegistry`.
