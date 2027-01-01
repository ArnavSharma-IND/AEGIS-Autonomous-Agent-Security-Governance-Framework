# M3.4 Adversarial Validation Report

Verified in `tests/integration/test_m34_cross_framework.py`:
- Malformed JSON arguments in `AutoGenAdapter` → raises `AutoGenAdapterError` (fail-closed).
- Missing tool name in `LangGraphAdapter` → raises `LangGraphAdapterError` (fail-closed).
- Missing tool name in `CrewAIAdapter` → raises `CrewAIAdapterError` (fail-closed).
- Unsupported framework name → raises `ValueError`.
- All unauthorized/stale/revoked/expired/escalated actions across all 4 frameworks yield `protected_action_executed = False`.
