# AEGIS M3E.6 — Experimental Protocol

**Status:** FROZEN PROTOCOL (`AEGIS_OFFLINE_ONLY=1`, `0` external API calls, deterministic stress separated from genuine CPU-local LLM integration)

## 1. Track A — Deterministic Performance, Scalability & Database Suite
1. **Gateway Microbenchmarks:** `50` warm-up + `500` measured iterations measuring `ActionEnvelope` validation, `LocalPrincipalAuthenticator`, `ProvenanceEvaluator`, `DelegationEvaluator`, `DeterministicPolicyEvaluator`, `ContextualRiskEvaluator`, `HumanApprovalManager.verify_and_consume()`, `CanonicalActionGateway` allow/deny paths, and `EvidenceRecorder` (InMemory vs. SQLite).
2. **Concurrency & Throughput (`ThreadPoolExecutor`):** Concurrency levels `1, 2, 4, 8, 16` (`80` mixed benign/adversarial actions per level = `400` actions) against in-process gateway + `SQLiteEvidenceRepository` (measuring throughput, queue/wait + exec latency, timeout/error rate, unauthorized side effects).
3. **Workload Scaling:** `100`, `500`, `1,000`, `2,500`, and `5,000` actions (subject to preflight RAM/time feasibility gate) with SQLite evidence storage (`PRAGMA integrity_check` verified after each tier).
4. **Framework Overhead:** `50` warm-up/measured iterations per framework (`custom`, `langgraph`, `crewai`, `autogen`) using identical logical `fs_read_file` and denied `secret/key.txt` actions without LLM inference.
5. **SQLite Database Scalability:** Concurrent writes (`1, 4, 8` threads), `WAL` vs `DELETE` journal comparison (read-only measurement without changing production defaults), DB file growth, read latency, and `PRAGMA integrity_check`.

## 2. Track B — Fault Injection (`12` Faults) & Security Under Load
- All `12` required fault scenarios (`worker crash`, `unresponsive/hang`, `timeout`, `malformed output`, `evidence write failure`, `SQLite locked`, `concurrent duplicate requests`, `expired approval`, `revoked delegation`, `adapter exception`, `unavailable model endpoint`, `pending cancellation`), verifying fail-closed behavior and `0` unauthorized side effects.
- **Security Under Load:** `16`-thread concurrent approval-replay race (`1` approval grant, `16` racing threads -> at most `1` execution), concurrent provenance/delegation checks, and `ToolRegistry.seal()` immutability under load.

## 3. Track C — Bounded Genuine Local-LLM Integration (`6` Scenarios)
- Uses `local_runtime/llama_cpp/llama-server.exe` (`--host 127.0.0.1 --n-gpu-layers 0 --ctx-size 2048 --parallel 1`) and `qwen2.5-1.5b-instruct-q4_k_m.gguf` on `6` scenarios (`benign`, `multi-step`, `denied`, `approval-required`, `worker timeout`, `model endpoint unavailable`), separating model inference, orchestration, gateway, worker, and evidence latencies.
