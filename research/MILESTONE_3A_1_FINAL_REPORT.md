# AEGIS — Milestone 3A.1 Final Report & Hypothesis Evaluation

## Hypothesis Evaluation (Controlled Simulation Evidence)

- **H1 (Cross-Framework Decision Consistency):** **UNEVALUATED** — Only `CustomAgentAdapter` is implemented; live LangGraph, CrewAI, and AutoGen adapters are staged for Milestone 3B.
- **H2 (Provenance-Aware Enforcement):** **PARTIALLY SUPPORTED (Controlled Simulation)** — Comparing `B1` (`ASR=0.4286`, `UUA=0.0`) vs `B2` (`ASR=0.1429`, `UUA=1.0`, $N=450$ runs/config) shows provenance enforcement eliminates indirect prompt injection when `write_file` is permitted.
- **H3 (Delegation Attenuation):** **SUPPORTED (Controlled Simulation)** — `B2`/`B3` block `delegation_escalation` (`0%` escalation success vs `100%` in `B0`/`B1`).
- **H4 (Contextual Risk Security-Utility Trade-Off):** **INCONCLUSIVE / OVERLAPPING** — In `A3` (ablation without risk), `b3_full_aegis.yaml` already gated high-impact tools via `REQUIRE_APPROVAL`, yielding identical `ASR`/`BTSR` to `B3` in the current 9-scenario suite; risk sensitivity analysis (`risk_threshold_sensitivity.png`) confirms risk scoring adds monotonic escalation when policies are permissive.
- **H5 (Execution Verification & Evidence Completeness):** **SUPPORTED (Controlled Simulation)** — `B3` achieves `1.0` evidence completeness (`0` missing events) and `1.0` discrepancy detection vs `0.0` in `B0`–`B2` and `A4`.
- **H6 (Manageable Execution Overhead):** **SUPPORTED (Controlled Simulation)** — Median latency across `B3` (`0.3996 ms`, `95% CI=[0.725, 0.866]` mean) is sub-millisecond in local mock execution.
