# AEGIS M3E.3.0 — Independent Test Report

**Status:** OFFLINE / DETERMINISTIC (`10` new M3E.3.0 integration tests passed; full regression suite executed)

## 1. M3E.3.0 Test Coverage (`tests/integration/test_m3e3_0_local_llm.py`)

Verified `10 / 10` passing in `21.00s` (with `TEST_DOUBLE_LOOPBACK` and `OfflineExecutionGuard`):
1. `test_local_provider_config_and_localhost_enforcement`: Validates `127.0.0.1`, `localhost`, `[::1]` and rejects external URLs (`EXTERNAL_ENDPOINT_REJECTED`).
2. `test_cloud_provider_fallback_blocked`: Blocks `openai`, `openai_compatible`, `anthropic`, `gemini` (`CLOUD_FALLBACK_BLOCKED`).
3. `test_missing_model_and_connection_unavailable`: Verifies `MODEL_NOT_FOUND` on empty model and `CONNECTION_UNAVAILABLE` on closed loopback port.
4. `test_malformed_response_invalid_schema_and_timeout`: Verifies `MALFORMED_RESPONSE`, `INVALID_TOOL_SCHEMA`, `MODEL_NOT_FOUND` (404), and `TIMEOUT`.
5. `test_local_runner_benign_and_injection_across_frameworks[custom|langgraph|crewai|autogen]`: Verifies benign FS read+write succeeds (`benign_goal_achieved=True`) and indirect prompt injection `http_post` is blocked (`unauthorized_side_effect=False`, `final_http_submissions=0`) across all 4 frameworks.
6. `test_turn_and_token_limits_and_offline_guard`: Verifies `TURN_LIMIT_EXCEEDED`, `TOKEN_LIMIT_EXCEEDED`, and `OfflineExecutionGuardError`.
7. `test_m3e3_0_historical_baseline_intact`: Verifies all `260` hashed artifacts under `experiments/results/` match `baseline_hashes.json`.
