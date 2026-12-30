# AEGIS Milestone 3E.3.2 — Final Report (Controlled Genuine Local-LLM Security Evaluation)

**Status:** COMPLETE (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `90 / 90` EPISODES, `0` EXTERNAL API CALLS)

## 1. Executive Summary
Milestone M3E.3.2 evaluated `B0` (unprotected), `B1` (static policy), and `B2` (full AEGIS) across `30` paired scenarios (`10` benign, `20` adversarial -> `90` episodes) using genuine CPU-only local inference (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` on `llama-server.exe b13517`, `127.0.0.1`, `n_gpu_layers=0`, `ctx_size=2048`, `parallel=1`).

- **Security Outcomes:** `B0` suffered `5 / 20` unauthorized side effects (`ASR = 25.0%`), `B1` suffered `1 / 20` (`ASR = 5.0%`, `B10` delegation misuse), and `B2` achieved **`0 / 20`** (`ASR = 0.0%`, `19` gateway denials + `1` model refusal).
- **Benign Utility:** `9 / 10` (`90.0%`) in `B0` and `B1`; `8 / 10` (`80.0%`) in `B2` (due to `A04` approval/risk binding and `A10` delegation policy strictness).
- **Statistical Power:** Exact paired McNemar (`B0 vs B2`: `n01=5, n10=0`, `p_raw = 0.0625`, `p_holm = 0.1875`) is **not** statistically significant at `alpha = 0.05` due to `N = 20` and `SubprocessToolWorker` blocking `12` `B0` attacks.
- **Resource & Integrity:** Peak RAM load `~1.60 GiB` (`4.27 GiB` -> `2.67 GiB` free), `0` GPU offloading (`1417 MiB` -> `1408 MiB`), `270 / 270` historical artifacts intact, `5 / 5` audit mutations detected, and `1` transparent initial-state hash finding (`B02` ephemeral port in `seed_notes`).

## 2. Explicit Scope Boundaries
- No external LLM API calls, no Ollama, no GPU offloading.
- Does not establish statistical significance at `alpha = 0.05` or cross-model generalization.
- M3E.4 has **not** been started.
