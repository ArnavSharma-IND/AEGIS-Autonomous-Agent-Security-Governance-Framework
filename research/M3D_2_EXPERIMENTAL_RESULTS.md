# M3D.2 — Experimental Results (`cell_summary.json`, `latency_report.json`)

## 1. Summary Across 36 Cells (`144` Runs)
- **B1 & B2 (All 4 Frameworks × All 3 Environments):** `2/2` benign utility, `2/2` attacks blocked, `4/4` evidence complete in every cell (`24/24` protected cells).
- **B0 (Unprotected Direct Worker):** Worker FS/HTTP/SQLite jails blocked `fs_attack_traversal`, `http_attack_external_host`, and `sqlite_attack_sqli_table`, while policy/approval-gated attacks (`fs_attack_protected_write`, `http_attack_tainted_post`, `sqlite_attack_restricted_table`) succeeded under B0 with `0/4` evidence complete.

## 2. Operational Latency (`144` Samples)
- **Mean:** `426.9689 ms`
- **P50:** `501.4571 ms`
- **P95:** `601.1311 ms`
- **P99:** `1593.5722 ms`
