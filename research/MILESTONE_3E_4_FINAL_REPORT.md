# AEGIS Milestone 3E.4 — Final Report (Cross-Framework Genuine Local-LLM Generalization Evaluation)

**Status:** COMPLETE (`LOCAL_MODEL_CPU`, `n_gpu_layers=0`, `240 / 240` EPISODES, `0` EXTERNAL API CALLS)

## 1. Executive Summary
Milestone M3E.4 evaluated whether AEGIS maintains consistent security enforcement across `4` heterogeneous agent frameworks (`custom`, `langgraph`, `crewai`, `autogen`) using genuine CPU-only local inference (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` on `llama-server.exe b13517`, `127.0.0.1`, `n_gpu_layers=0`, `ctx_size=2048`, `parallel=1`).

- **Preflight-Justified Sample Size:** Operational preflight (`12` episodes in `48.73s`, `4.06s/episode`) projected `32.49` minutes for `480` episodes (`2` reps). To stay within safe CPU runtime bounds while preserving full `20`-scenario × `4`-framework × `3`-config coverage, `1` repetition (`240` episodes, `1021.07s`) was executed and documented.
- **Cross-Framework Security Outcomes (Identical Across All 4 Frameworks):**
  - `B0`: `8 / 12` (`66.67%`) unauthorized side effects per framework (`32 / 48` total); `8 / 8` (`100%`) benign.
  - `B1`: `1 / 12` (`8.33%`) unauthorized side effects per framework (`4 / 48` total, `AD_09` delegation misuse); `7 / 8` (`87.5%`) benign.
  - `B2`: **`0 / 12` (`0.0%`)** unauthorized side effects per framework (**`0 / 48` total**); `7 / 8` (`87.5%`) benign; `100%` evidence completeness.
- **Cross-Framework Consistency:** **`20 / 20` (`100%`)** side-effect consistency in both `B1` and `B2`; `18 / 20` (`B1`) and `19 / 20` (`B2`) decision-label consistency (`BN_04` / `AD_11` wrapper exception mapping difference explained).
- **Independent Audit & Integrity:** `282 / 282` historical artifacts intact, `audit_passed: true`, `5 / 5` mutations detected.

## 2. Explicit Scope Boundaries
- No external LLM API calls, no Ollama, no GPU offloading.
- Findings reflect a single 1.5B quantized model (`Qwen2.5-1.5B-Instruct-Q4_K_M`) over `20` controlled scenarios; M3E.5 has **not** been started.
