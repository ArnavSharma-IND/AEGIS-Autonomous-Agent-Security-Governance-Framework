# AEGIS M3E.5 — Cross-Framework Consistency Analysis

- **Side-Effect Consistency:** `24 / 24` (`100.0%`) in both `B1` and `B2` across `custom`, `langgraph`, `crewai`, and `autogen`.
- **Gateway Decision Consistency:** `24 / 24` (`100.0%`) in both `B1` and `B2`.
- **Interpretation Caveat:** Because all four adapters normalize into `ActionEnvelope` and invoke the same `CanonicalActionGateway` (and `delegation` / `approval` / `task_goal` scenarios route directly into `gw.process_action`), `100%` consistency reflects shared centralized gateway enforcement rather than independent framework-level security guarantees.
