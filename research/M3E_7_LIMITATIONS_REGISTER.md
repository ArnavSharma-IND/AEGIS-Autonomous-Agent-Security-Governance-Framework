# AEGIS M3E.7 — Consolidated Research Limitations Register

| Limitation | Severity | Affected Claims | Research Impact | Prevents Publication? |
|---|---|---|---|---|
| Small single local model (`Qwen2.5-1.5B-Instruct-Q4_K_M`) | High | `C01–C07, C12` | Cannot generalize to larger or cloud models | No (if scoped to 1.5B local) |
| Correlated 4-framework observations (`N=12`/`18` scenarios) | High | `C02` (`B1 vs B2`) | Pooled `p_holm=0.000488` overstated; true scenario `p_holm=0.25` | Prevents claiming `B1 vs B2` statistical significance |
| 1 repetition in M3E.4 / M3E.5 | Medium | `C01–C05` | No variance estimate across stochastic LLM runs | No (with temp=0.0) |
| Simulated `LocalFilesystem` / `LocalMockHTTPServer` | Medium | `C08, C12` | Does not test real external APIs or OS containers | No (with explicit scope) |
| Shared `CanonicalActionGateway` across adapters | Medium | `C03` | Consistency reflects shared gateway, not independent framework security | No (if stated explicitly) |
| Python-level `OfflineExecutionGuard` & Windows symlink limits | Medium | `C08` | Not OS-level container/VM isolation | No |
| Single-lock `SQLiteEvidenceRepository` & uncheckpointed WAL test | Medium | `C09, C10` | Caps concurrency at `~50–66 rps`; `5.54x` WAL speedup is config-specific | Requires scoped wording for `C10` |
