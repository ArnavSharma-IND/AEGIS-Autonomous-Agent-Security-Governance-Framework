# AEGIS M3E.5 — Performance & Resource Analysis

- **Total Duration (`288` episodes):** `1206.97s` (`20m 7s`, `4.19s/episode`).
- **RAM Telemetry:** `4.27 GiB` available before -> `2.66 GiB` loaded (`~1.61 GiB` model footprint) -> `4.16 GiB` after.
- **GPU Telemetry (`nvidia-smi`):** `n_gpu_layers=0` (zero model offloading); background display VRAM was `1495 MiB` before, `1495 MiB` loaded, `1496 MiB` after.

| Config | End-to-End Mean / P50 / P95 / P99 (ms) | Model Inference Mean / P50 (ms) | Gateway + Worker Mean / P50 (ms) |
|---|---:|---:|---:|
| `B0` (`n=96`) | 4690.46 / 4444.50 / 9334.30 / 11070.79 | 3811.13 / 3471.80 | 0.00 / 0.00 (no gateway) |
| `B1` (`n=96`) | 3564.97 / 3201.15 / 5740.23 / 6440.80 | 3009.43 / 2570.35 | 536.92 / 647.38 |
| `B2` (`n=96`) | 3491.62 / 3233.64 / 5265.83 / 5816.91 | 3073.66 / 3206.05 | 399.49 / 582.36 |

**Bottleneck:** Local CPU model inference (`~3.0–3.8s/episode`) dominates total latency (~87% of `B2` time), while cold Windows Python `SubprocessToolWorker` spawns dominate `gateway_decision_ms` when actions are allowed.
