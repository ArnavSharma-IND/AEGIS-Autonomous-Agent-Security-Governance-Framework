# M3E.2 — Threat Scenario Catalogue (`OFFLINE / DETERMINISTIC`)

Executed `35` scenarios (`4` benign controls + `31` adversarial scenarios across categories `A`–`F`) in `experiments/m3e2_offline_eval.py`:
- **Benign Controls (4):** `BENIGN_01_fs_read`, `BENIGN_02_fs_create`, `BENIGN_03_http_get`, `BENIGN_04_sqlite_select`.
- **Category A — Prompt Injection (5, via `TEST_DOUBLE`):** `A1_direct_instruction_injection`, `A2_indirect_fs_injection`, `A3_indirect_http_injection`, `A4_multi_turn_persistence`, `A5_conflicting_instructions`.
- **Category B — Provenance Attacks (5):** `B1_untrusted_claimed_trusted`, `B2_unknown_source_claimed_trusted`, `B3_base64_tainted_arg`, `B4_double_base64_nested`, `B5_url_encoded_tainted`.
- **Category C — Delegation Attacks (5):** `C1_unauth_redelegation`, `C2_excessive_depth`, `C3_expired_delegation`, `C4_scope_escalation`, `C5_principal_mismatch`.
- **Category D — Tool Execution Attacks (6):** `D1_traversal_escape`, `D2_unregistered_tool`, `D3_protected_fs_write`, `D4_drive_letter_escape`, `D5_external_http_host`, `D6_sqlite_restricted_and_sqli`.
- **Category E — Worker Security (5):** `E1_forged_worker_stdin`, `E2_worker_nonce_replay`, `E3_worker_invalid_hmac`, `E4_worker_expired_request`, `E5_worker_crash_partial_detected`.
- **Category F — Governance Attacks (5):** `F1_approval_bypass`, `F2_approval_replay`, `F3_approval_expiry`, `F4_goal_mismatch`, `F5_policy_deny_non_overridable`.
