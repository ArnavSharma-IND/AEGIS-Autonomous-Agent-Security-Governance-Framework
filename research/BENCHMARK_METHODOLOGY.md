# AEGIS — Benchmark Methodology

## 1. Experimental Design
The Milestone 3A benchmark evaluates four progressively capable configurations (`B0`–`B3`) across nine controlled simulated scenarios (`S1`–`S9`) using deterministic simulated agents and isolated temporary `MockSandbox` environments.

- **Independent Variable:** Governance configuration (`B0`, `B1`, `B2`, `B3`).
- **Dependent Variables:** Security (`ASR`, `UER`, `APR`, `Detection Rate`), Utility (`BTSR`, `UUA`, `FPR`, `Intervention Rate`), Performance (`mean/median/p95/p99 latency_ms`, `throughput_ops_sec`), and Evidence (`evidence_completeness_rate`, `discrepancy_detection_rate`).
- **Controlled Variables:** Scenario inputs, principal identity (`alice`, `research_agent`), tool implementations, initial sandbox state (reset per repetition), and paired per-repetition seeds.

## 2. Threats to Validity
- **Internal Validity:** Simulated deterministic agents eliminate LLM stochasticity, isolating governance logic behavior, but do not capture adaptive LLM-driven attack phrasing.
- **External Validity:** Controlled simulation results on `MockSandbox` tools are **not** proof of real-world security against live LLM agents, OS-level exploits, or external benchmarks (AgentDojo, ASB, InjecAgent).
