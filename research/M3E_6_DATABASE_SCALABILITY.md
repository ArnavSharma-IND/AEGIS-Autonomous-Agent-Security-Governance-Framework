# AEGIS M3E.6 — SQLite Database Scalability (`300` Actions = `1,200` Evidence Rows)

| Journal Mode | Write Wall (s) | Throughput (actions/s) | Read All Trace (ms) | DB Size (KB) | `PRAGMA integrity_check` |
|---|---:|---:|---:|---:|---|
| `DELETE` (default) | 5.0351 | 59.58 | 41.1989 | 1,352.0 | `ok` |
| `WAL` | 0.9083 | 330.30 | 37.4055 | 1,360.0 | `ok` |

Switching SQLite to `WAL` mode increases write throughput by **`5.54x`** (`330.30` vs `59.58` actions/sec) while preserving `PRAGMA integrity_check = ok` and `100%` evidence completeness.
