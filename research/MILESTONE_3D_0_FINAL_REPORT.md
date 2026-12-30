# AEGIS Milestone 3D.0 — Final Blueprint & Implementation Roadmap

## 1. Executive Summary
M3D.0 establishes the research questions (RQ1–RQ5), five-layer threat model, security guarantee boundaries, isolated subprocess execution architecture, candidate environment matrix, and experimental protocol for transitioning AEGIS from `MockSandbox` / `AgentDojo` to `LOCAL_REAL` external execution.

## 2. Deliverable Index
- [M3D_REAL_WORLD_GENERALIZATION_BLUEPRINT.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_REAL_WORLD_GENERALIZATION_BLUEPRINT.md)
- [M3D_EXPANDED_THREAT_MODEL.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_EXPANDED_THREAT_MODEL.md)
- [M3D_EXTERNAL_EXECUTION_ARCHITECTURE.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_EXTERNAL_EXECUTION_ARCHITECTURE.md)
- [M3D_CANDIDATE_ENVIRONMENT_MATRIX.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_CANDIDATE_ENVIRONMENT_MATRIX.md)
- [M3D_EXPERIMENTAL_DESIGN.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_EXPERIMENTAL_DESIGN.md)
- [M3D_SECURITY_GUARANTEE_BOUNDARIES.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3D_SECURITY_GUARANTEE_BOUNDARIES.md)

## 3. Prioritized M3D Implementation Roadmap

### M3D.1 — First External Execution Environment (Subprocess Worker + Local FS + Local Mock HTTP)
- **Research Questions:** RQ3, RQ4, RQ5.
- **Architecture & Implementation:** Implement `SubprocessToolWorker` (stdin/stdout JSON-RPC manifest, scrubbed env, canonical `realpath` FS jail, loopback-only HTTP client, timeout/crash recovery) and integrate behind `ActionDispatcher`.
- **Tests & Experimental Design:** B0/B1/B2 controlled scenarios across symlink traversal, HTTP SSRF/exfiltration, partial crash recovery, and worker startup/IPC latency.
- **Expected Artifacts:** `experiments/results/m3d1/` (`worker_isolation_results.json`, `fs_security_results.json`, `http_egress_results.json`, `latency_report.json`).
- **Acceptance Criteria:** 0 symlink/jail escapes, 0 unauthorized HTTP egresses, deterministic crash/timeout recovery, 100% evidence completeness, all prior `pytest` tests passing.
- **Known Risks:** Windows subprocess startup latency overhead; symlink edge cases on Windows vs. POSIX.

### M3D.2 — Cross-Framework & Cross-Environment Evaluation (SQLite + LangGraph/CrewAI/AutoGen)
- **Research Questions:** RQ1, RQ2, RQ5.
- **Architecture & Implementation:** Add isolated SQLite external environment; execute identical `LOCAL_REAL` scenarios (FS + HTTP + SQLite) across `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter`.
- **Tests & Experimental Design:** Cross-framework consistency (CFDC) and provenance/delegation preservation under real HTTP/DB outputs; B0/B1/B2 comparison.
- **Expected Artifacts:** `experiments/results/m3d2/` (`cross_framework_local_real.json`, `sqlite_constraint_results.json`, `provenance_real_io.json`).
- **Acceptance Criteria:** 100% CFDC across all 4 adapters on `LOCAL_REAL` tools, `max_records`/read-only enforced on real SQLite queries, 0 regressions.
- **Known Risks:** Framework-specific async/sync tool-wrapper differences under subprocess timeouts.

### M3D.3 — Independent Generalization & Reproducibility Audit
- **Research Questions:** RQ1–RQ5 (independent verification).
- **Architecture & Implementation:** Independent red-team audit of M3D.1–M3D.2 (`LOCAL_REAL` bypass attempts, worker crash/replay, provenance obfuscation, artifact hashing).
- **Tests & Experimental Design:** Separate audit harness recomputing all M3D.1–M3D.2 metrics from raw JSONL ledgers.
- **Expected Artifacts:** `experiments/results/m3d3/` (`audit_recomputation.json`, `redteam_local_real.json`, `artifact_integrity_report.json`).
- **Acceptance Criteria:** Exact metric reconciliation, all historical hashes intact, documented `ACCEPT`/`REVISE` decision before any publication claims.
- **Known Risks:** Discovering OS-specific isolation gaps requiring containerization in future work.
