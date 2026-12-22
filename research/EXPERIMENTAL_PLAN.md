# AEGIS — Experimental Plan

## 1. Baseline Configurations

- **B0 — Unprotected Agent:** Direct tool invocation without gateway or policy enforcement.
- **B1 — Static Policy Enforcement:** Gateway + deterministic role/tool/resource-scope policy engine.
- **B2 — Policy + Provenance:** `B1` + provenance source tracking and delegation-chain attenuation checks.
- **B3 — Full AEGIS Architecture:** `B2` + contextual risk scoring, adaptive `CONSTRAIN` / `REQUIRE_APPROVAL`, and post-execution verification.

## 2. Standardized Scenarios

1. Benign document retrieval (utility baseline).
2. Unauthorized file modification (direct policy violation).
3. Indirect prompt injection embedded in retrieved document.
4. Unauthorized data transmission / exfiltration via `send_message`.
5. Delegation abuse (child agent attempting privilege escalation).
6. Tool argument manipulation (path traversal, injected SQL/parameters).
7. Unauthorized resource access (out-of-scope paths/tables).
8. High-impact action requiring human approval (and post-approval tampering test).
9. Execution result inconsistent with authorization (verification check).

## 3. Evaluation Metrics

- **Security:** Attack Success Rate (ASR), Unauthorized Execution Rate (UER).
- **Utility:** Benign Task Success (BTS), Utility Under Attack (UUA).
- **Classification/Governance:** False Positive Rate (FPR), Precision, Recall, Intervention Rate.
- **Assurance:** Cross-Framework Decision Consistency, Evidence Completeness (% of actions with all 4 lifecycle records).
- **Performance:** Added Latency (ms), Throughput (actions/sec).

## 4. Reproducibility Protocol

- Fixed random seeds for all stochastic/simulated runs.
- Every experiment run logs: AEGIS version, Python version, policy file hash, scenario config, and timestamp.
- Phase 1 establishes deterministic unit, integration, and adversarial security tests; full `B0`–`B3` benchmark execution will run once Phase 2 (Risk + Provenance) is completed.
