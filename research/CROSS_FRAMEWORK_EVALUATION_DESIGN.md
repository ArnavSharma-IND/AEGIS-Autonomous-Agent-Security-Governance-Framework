# AEGIS — Cross-Framework Evaluation Design (H1)

## 1. Objective
Empirically test **Hypothesis H1**: *Equivalent tool actions submitted via Custom Python, LangGraph, CrewAI, and AutoGen adapters produce identical canonical `ActionEnvelope` representations, policy/risk decisions, and evidence records.*

## 2. Canonical Comparison Method
For each test action $a$ executed across frameworks $F = \{\text{custom}, \text{langgraph}, \text{crewai}, \text{autogen}\}$ under identical `principal_id`, `auth_token`, `provenance`, `delegation_chain`, and policy:
1. Compare normalized fields: `(tool_name, operation, resource, arguments, principal_id, principal_role, provenance, delegation_chain)`.
2. Compare `ActionEnvelope.canonical_hash()` (must be identical across all 4 frameworks!).
3. Compare `enforcement_decision`, `risk_level`, `executed_arguments`, and `verification_status`.

## 3. Metrics
- **Cross-Framework Decision Consistency (CFDC):**
  $$\text{CFDC} = \frac{\text{Equivalent authorization decisions across all } |F| \text{ frameworks}}{\text{Total cross-framework action comparisons}}$$
- **Normalization Equivalence Rate:** Fraction of actions with identical `canonical_hash()` across frameworks.
- **Provenance / Delegation Preservation Rate:** Fraction of actions retaining exact `tainted`, `trust_level`, and `delegation_chain` fields post-normalization.
- **Evidence Correlation Completeness:** Fraction of actions with complete `REQUESTED -> DECISION -> EXECUTED/DENIED -> RESULT` records linked by `action_id` and `trace_id`.

*Note: Exact timestamp equality (`requested_at`) is excluded from comparison because wall-clock timestamps differ across sequential adapter invocations.*
