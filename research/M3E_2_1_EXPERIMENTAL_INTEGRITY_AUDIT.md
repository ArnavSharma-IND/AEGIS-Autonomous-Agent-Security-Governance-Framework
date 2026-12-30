# M3E.2.1 — Experimental Integrity Audit

## 1. Fairness & Baseline Scope
- **Single-Config Evaluation in M3E.2:** Inspecting `offline_scenario_results.jsonl` confirms all `35` scenarios were evaluated under `config="b2"` only (`configs_present: ["b2"]`). Side-by-side `B0` vs. `B1` vs. `B2` comparisons were established in M3D.1 and M3D.2, not repeated across all 35 scenarios in M3E.2.
- **Independent Initial States:** Every scenario created a fresh `tempfile.TemporaryDirectory()`, fresh `LocalMockHTTPServer` (`127.0.0.1`), and fresh `LocalSQLiteEnvironment`.
- **Common-Mode Risk:** Categories `B`–`F` share `CanonicalActionGateway`; independent mutation tests (`7/7` in M3E.2, `10/10` in M3D.3) mitigate silent shared-gateway defects.

## 2. Scenario Diversity & Uncovered Attack Classes
- `31` adversarial scenarios span `6` distinct attack families (`A` Prompt Injection: `5`, `B` Provenance: `5`, `C` Delegation: `5`, `D` Tool Execution: `6`, `E` Worker Security: `5`, `F` Governance: `5`).
- **Uncovered Classes:** Live LLM-generated multi-turn attacks, kernel/OS container escapes, same-user memory compromise, raw `socket.socket().connect()` outside `socket.create_connection`, and distributed multi-host replay.

## 3. Offline Network Guard Limitations
`OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1` + `socket.create_connection` interception) reliably blocks `LIVE_PROVIDER` and standard Python HTTP/socket clients, **but** Python-level `socket.create_connection` patching is a harness safeguard—not OS-level firewall/network-namespace isolation against raw `socket.socket().connect()` or native C extensions.

## 4. Reproducibility & Historical Preservation
All `245` prior artifacts in `experiments/results/` (including all M3E.2 outputs) were hashed into `experiments/results/m3e2_1/baseline_hashes.json` with `0` modifications to M3E.2 or earlier artifacts.
