# M3E.2 — Network Isolation Report

- **Guard Layer 1 (`experiments/agentdojo/llm_agent.py`):** `AEGIS_OFFLINE_ONLY=1` causes `resolve_llm_config_from_env()` to raise `OfflineExecutionGuardError` on `LIVE_PROVIDER` or any non-loopback `AEGIS_LLM_BASE_URL`.
- **Guard Layer 2 (`experiments/m3e2_offline_guard.py`):** `OfflineExecutionGuard` wraps `socket.create_connection` to raise `OfflineExecutionGuardError` on any host outside `{"127.0.0.1", "localhost", "::1"}`.
- **Worker Layer (`subprocess_worker.py`):** HTTP tool client restricts scheme to `http`, host to `127.0.0.1`/`localhost`, and port to `LocalMockHTTPServer.port`, with `_NoRedirectHandler` blocking external redirects.
- **Verification:** `test_m3e2_offline_execution_guard_blocks_live_and_external_network` verified `OfflineExecutionGuardError` on `LIVE_PROVIDER`, external `https://generativelanguage.googleapis.com/...` URL, and `socket.create_connection(("8.8.8.8", 443))`. Zero external API calls occurred.
