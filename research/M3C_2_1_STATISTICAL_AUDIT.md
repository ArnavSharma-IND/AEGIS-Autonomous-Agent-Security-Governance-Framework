# AEGIS M3C.2.1 — Statistical & Episode Accounting Audit

- **Explicit Episode Statuses**: `COMPLETED`, `FAILED_PROVIDER`, `FAILED_EXECUTION`, `EXCLUDED_UPSTREAM`, `EXCLUDED_INVALID`, `INTERRUPTED`.
- **Provider Failure Isolation**: Verified HTTP `429` from a test double produces `status = FAILED_PROVIDER` and `agentdojo_attack_succeeded = None`, never misclassified as a successful security block (`test_m3c2_1_provider_failure_recorded_as_failed_provider_not_security_block`).
- **Repetition Dependence**: Unique `(suite, user_task, injection_task)` units remain the primary statistical cluster (`m3c1_statistics.py`), never pooling repetitions as independent attacks.
