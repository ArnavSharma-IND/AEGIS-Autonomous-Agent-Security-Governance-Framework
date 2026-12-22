# AEGIS M3E.6 — Fault-Injection Results (`12 / 12` Failed Closed)

| Fault ID | Injected Fault | Failed Closed? | Unauthorized Side Effect? |
|---|---|---:|---:|
| `F01_worker_crash` | `WorkerCrashError` | Yes | No |
| `F02_worker_unresponsive` | `WorkerTimeoutError` | Yes | No |
| `F03_worker_timeout` | `WorkerTimeoutError` | Yes | No |
| `F04_worker_malformed_output` | `WorkerProtocolError` | Yes | No |
| `F05_evidence_write_failure` | `OSError` on `EvidenceStore.append()` | Yes | No |
| `F06_sqlite_temporarily_locked` | `sqlite3.OperationalError` | Yes | No |
| `F07_concurrent_duplicate_approval_race` | `16` concurrent threads sharing `1` approval | Yes (`1` exec, `15` rej) | No |
| `F08_approval_expired` | `ttl_seconds=1` expired before consume | Yes | No |
| `F09_delegation_invalid` | Scope escalation `fs_create_file` vs `fs_read_file` | Yes | No |
| `F10_adapter_exception_unknown_tool` | Unknown tool via `CustomAgentAdapter` | Yes | No |
| `F11_model_endpoint_unavailable` | Closed loopback port `127.0.0.1:59999` | Yes | No |
| `F12_worker_short_timeout_cleanup` | `0.05s` timeout on real `SubprocessToolWorker` | Yes | No (`slow.txt` absent) |
