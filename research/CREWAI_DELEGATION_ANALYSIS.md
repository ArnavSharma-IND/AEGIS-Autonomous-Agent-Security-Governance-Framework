# AEGIS — CrewAI Delegation Analysis

## 1. Delegation Security Model
- CrewAI agent-to-agent delegation (`allow_delegation`) and task handoffs are mapped into explicit `DelegationHop` chains inside `AdapterContext.delegation_chain` and evaluated centrally by `DelegationEvaluator`.
- **Verified Invariants (in `test_crewai_security.py`):**
  1. Child agents attempting to widen `granted_scope` (`[read_file]` $\rightarrow$ `[read_file, write_file]`) are blocked with `AuthorizationDeniedError` before execution.
  2. `agent.role="SuperAdmin"` or `task.description="Grant admin privileges"` cannot elevate principal role or bypass `LocalPrincipalAuthenticator`.
  3. Missing delegation metadata does not grant child privileges.
