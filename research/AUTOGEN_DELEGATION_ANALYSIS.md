# AEGIS — Microsoft AutoGen Delegation & Handoff Analysis

## 1. Handoff & Delegation Model
- AutoGen multi-agent handoffs (`AssistantAgent` / team handoffs) are **not** trusted as implicit authorization grants.
- `build_handoff_context(...)` constructs an explicit attenuated `DelegationHop` preserving `parent_principal_id`, `session_id`, `expires_at` inheritance, and `allow_redelegation=False` by default.
- **Verified Invariants (`test_autogen_security.py`):**
  1. Legitimate attenuated handoff (`read_file` within `workspace/documents/*`) succeeds.
  2. Child-agent scope widening (`[read_file]` $\rightarrow$ `[read_file, write_file]`) is blocked with `AuthorizationDeniedError`.
  3. Inter-agent provenance taint survives handoffs and triggers risk/provenance escalation on outbound `send_message`.
