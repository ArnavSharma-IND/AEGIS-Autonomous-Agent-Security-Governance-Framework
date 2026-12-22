# AEGIS M3E.6 — Resource Analysis

- **Total Deterministic + Fault + Bounded LLM Suite Duration:** `213.26s` (`3m 33s`).
- **System RAM:** `3.53 GiB` available before -> `4.00 GiB` available after cleanup (no memory leak across `5,000`-action scaling and `400`-action concurrency runs).
- **GPU VRAM (`nvidia-smi`):** `1566 MiB` before -> `1617 MiB` after (`n_gpu_layers=0`; background OS display activity only, zero model GPU offloading).
- **SQLite Storage Growth:** Linear at `~4.47 KB` per `4`-stage action (`472 KB` at `100` actions -> `22,364 KB` at `5,000` actions / `20,000` rows).
