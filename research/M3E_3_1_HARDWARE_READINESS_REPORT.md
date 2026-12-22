# AEGIS M3E.3.1 — Hardware Readiness Report

**Status:** HARDWARE & INVENTORY AUDIT COMPLETE (NO SOFTWARE INSTALLED OR DOWNLOADED)

## 1. Detected System Specifications

| Component | Measured Value |
|---|---|
| Operating System | `Windows-11-10.0.26300-SP0` (`AMD64`) |
| CPU | `Intel64 Family 6 Model 183 Stepping 1, GenuineIntel` (`20` logical CPUs) |
| System RAM (Total / Available) | `15.71 GiB` total / `3.06 GiB` available (`80%` memory load) |
| GPU | `NVIDIA GeForce RTX 4060 Laptop GPU` |
| NVIDIA Driver | `581.86` |
| GPU VRAM (Total / Used / Free) | `8188 MiB` total / `1643 MiB` used / `6315 MiB` (~`6.17 GiB`) free |
| Disk (`C:/` Total / Free) | `951.65 GiB` total / `606.25 GiB` free |
| Ollama CLI / Binary | Not installed (`ollama_on_path: null`, `AppData\Local\Programs\Ollama\ollama.exe: false`, `Program Files\Ollama\ollama.exe: false`) |
| Local Ollama Model Inventory | None (`~/.ollama/models` does not exist) |
| Historical Artifacts Hashed | `264` files in `experiments/results/m3e3_1/baseline_hashes.json` |

## 2. Resource Constraints Assessment

- Disk space (`606.25 GiB` free) is abundant for Ollama and a compact quantized model.
- System RAM currently has only `3.06 GiB` free (`80%` used), while GPU VRAM has `6315 MiB` (`6.17 GiB`) free.
- Therefore, the selected model **must** fit entirely inside the `6.17 GiB` free GPU VRAM (including KV cache for `num_ctx=4096`) to avoid spilling into system RAM.
