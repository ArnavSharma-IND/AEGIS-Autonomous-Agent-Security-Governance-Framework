# AEGIS M3E.6 — Framework Overhead Analysis (`30` Measured Iterations)

| Framework | Mean (ms) | Median (ms) | P90 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Stdev (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `custom` | 0.2905 | 0.2310 | 0.4528 | 0.4994 | 0.5270 | 0.5339 | 0.1231 |
| `crewai` | 3.3155 | 3.1372 | 4.2317 | 5.0639 | 7.4181 | 8.3633 | 1.2138 |
| `langgraph` | 5.8553 | 5.7453 | 7.4096 | 7.9894 | 8.7444 | 9.0278 | 1.1343 |
| `autogen` | 8.8901 | 4.4578 | 25.7018 | 28.1203 | 30.1228 | 30.4869 | 9.3466 |

All four framework wrappers add `< 9 ms` mean orchestration overhead (`0.29–8.89 ms`), which is `< 0.5%` of CPU-local `Qwen2.5-1.5B` inference latency (`~1,200–3,800 ms`).
