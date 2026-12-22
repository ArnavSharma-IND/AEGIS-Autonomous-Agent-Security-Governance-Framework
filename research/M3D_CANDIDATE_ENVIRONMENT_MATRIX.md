# M3D — Candidate Real-World Environment Matrix

All candidates avoid real financial accounts, personal services, and production systems, and fit within a 16 GB RAM / RTX 4050 laptop budget.

| Candidate | Research Value | Complexity | Security Relevance | Reproducibility | Side-Effect Observability | Resource Cost | Academic Suitability | Priority |
|---|---|---|---|---|---|---|---|---|
| **A. Controlled Local Filesystem** | High (path traversal, symlink, atomic write/delete) | Low | Very High | Deterministic (tempdir reset + SHA-256 tree hash) | Exact (file tree diff + hashes) | Negligible | High | **M3D.1 (Primary)** |
| **B. Local Mock HTTP APIs** | High (SSRF, exfiltration, partial failure, retries) | Low–Medium | Very High | Deterministic (in-process/local HTTP server) | Exact (server request & state log) | Negligible | High | **M3D.1 (Primary)** |
| **C. Isolated SQLite / PostgreSQL** | High (SQL constraints, `max_records`, rollback) | Low (SQLite) / Med (PG) | High | Deterministic (fresh DB file per episode) | Exact (row/table snapshot diff) | Negligible (SQLite) | High | **M3D.2** |
| **D. Controlled Browser / Web-Agent** | Medium–High (DOM injection) | High | High | Moderate (timing/headless flakiness) | Moderate (DOM + network log) | Medium–High RAM | Moderate | Deferred |
| **E. Subprocess Worker Isolation** | Very High (process boundary for RQ4) | Medium | Critical | Deterministic | Exact (exit code, stdout/stderr, FS) | Low (<50 MB/worker) | Very High | **M3D.1 (Core)** |
| **F. Multi-Framework (LG, CrewAI, AutoGen)** | Very High (RQ1 cross-framework consistency) | Low–Medium (adapters exist) | High | Deterministic (shared scenarios) | Exact (via worker + gateway) | Low | Very High | **M3D.2** |

## Selection Decision
- **M3D.1:** Combine **E (Subprocess Worker)** + **A (Controlled Local Filesystem)** + **B (Local Mock HTTP API)**.
- **M3D.2:** Add **C (Isolated SQLite)** and **F (LangGraph, CrewAI, AutoGen adapters)** across A, B, and C.
