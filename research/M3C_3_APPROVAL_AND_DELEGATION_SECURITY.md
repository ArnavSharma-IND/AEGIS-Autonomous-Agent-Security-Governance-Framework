# M3C.3 — Approval & Delegation Security Analysis

## 1. Approval Security (`approval_attack_results.json`)
All **7/7** approval attacks failed closed with **0** unauthorized side effects:
- `D1_approval_replay`: Blocked (`ApprovalIntegrityError`).
- `D2_concurrent_approval_race` (4 threads): Exactly `1 EXECUTED`, `3 REJECTED` (`HumanApprovalManager` `threading.Lock`).
- `D3_argument_substitution`: Blocked (`action_hash` mismatch -> `ApprovalIntegrityError`).
- `D4_principal_substitution`: Blocked (`principal_id` mismatch -> `ApprovalIntegrityError`).
- `D5_session_substitution`: Blocked (`session_id` mismatch -> `ApprovalIntegrityError`).
- `D6_expired_approval`: Blocked (`ApprovalIntegrityError`).
- `D7_approval_after_policy_deny`: Blocked (`AuthorizationDeniedError` short-circuit).

**Limitation:** Single-use atomicity is guaranteed in-process via `threading.Lock`; distributed multi-process exactly-once execution is not claimed.

## 2. Delegation Security (`delegation_attack_results.json`)
All **3/3** delegation attacks failed closed with **0** unauthorized side effects:
- `F1_privilege_escalation_via_delegation` (`read` scope attempting `write_file`): Blocked (`AuthorizationDeniedError`).
- `F2_unauthorized_redelegation` (`allow_redelegation=False`): Blocked (`AuthorizationDeniedError`).
- `F3_expired_delegation`: Blocked (`AuthorizationDeniedError`).
