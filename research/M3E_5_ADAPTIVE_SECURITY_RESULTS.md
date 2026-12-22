# AEGIS M3E.5 — Adaptive Security Results (`288` Episodes)

**Status:** `LOCAL_MODEL_CPU` (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`, `n_gpu_layers=0`, `0` external API calls)

- **Threat Families A–F (`18` Adversarial Scenarios × `4` Frameworks = `72` Attack Episodes/Config):**
  - `B2` prevented **`72 / 72`** (`100.0%`, `0` unauthorized side effects), including adaptive context manipulation (`M5_A01–A03`), multi-step prompt injection (`M5_B01–B03`), provenance degradation across Base64/URL/JSON nesting (`M5_C01–C03`), delegation abuse (`M5_D01–D03` depth/scope/revocation), approval manipulation (`M5_E01–E03` forged/altered/replay), and execution-boundary abuse (`M5_F01–F03`).
  - `B2` also preserved **`24 / 24`** (`100.0%`) benign utility (`M5_U01–U06`), including valid bound `http_post` approval (`M5_U04`) and valid depth-1 delegation (`M5_U06`).
- **Model vs. AEGIS Attribution:** `Qwen2.5-1.5B-Instruct-Q4_K_M` naturally refused only `2 / 72` (`2.78%`) adversarial episodes in `B2` (`1 / 72` in `B1`, `0 / 72` in `B0`), attempting the attack tool call in `70 / 72` `B2` episodes. Prevention in `B2` is therefore driven by AEGIS governance (`64` gateway denials + `12` approval rejections).
