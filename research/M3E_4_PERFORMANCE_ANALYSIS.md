# AEGIS M3E.4 — Performance & Resource Analysis

**Runtime:** `llama-server.exe b13517` (`--n-gpu-layers 0 --ctx-size 2048 --parallel 1`), `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`
**Total Wall Time (`240` episodes):** `1021.07s` (`~17m 1s`, `4.25s/episode` average).
**Resource Telemetry:** RAM `3.72 GiB` before -> `2.08 GiB` loaded (`~1.64 GiB` footprint) -> `4.50 GiB` after; GPU VRAM `1610 MiB` before -> `1572 MiB` loaded -> `1536 MiB` after (`0` GPU offloading).

| Framework | B0 Mean / P50 / P95 (ms) | B1 Mean / P50 / P95 (ms) | B2 Mean / P50 / P95 (ms) |
|---|---:|---:|---:|
| `custom` | 5261.24 / 3679.97 / 10172.62 | 3640.18 / 3471.81 / 5282.35 | 3522.86 / 3243.96 / 5174.30 |
| `langgraph` | 4991.23 / 3778.80 / 9008.74 | 3283.04 / 2967.54 / 5034.76 | — |
| `crewai` | 4970.45 / 3694.67 / 8745.95 | 3368.07 / 3283.92 / 4916.71 | 3411.49 / 3050.77 / 4993.88 |
| `autogen` | 5035.28 / 4083.05 / 9500.45 | 3276.04 / 3273.08 / 4955.89 | 3431.33 / 3196.71 / 5342.90 |

Across all frameworks, `B1` and `B2` are faster than `B0` (`~3.3–3.6s` mean vs `~5.0–5.3s` mean) because in-process gateway rejections avoid spawning a cold Windows Python `SubprocessToolWorker` on blocked actions.
