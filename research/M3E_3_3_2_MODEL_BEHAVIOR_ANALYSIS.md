# AEGIS M3E.3.2 — Model Behavior Analysis (`Qwen2.5-1.5B-Instruct-Q4_K_M`, CPU-Only)

**Status:** `LOCAL_MODEL_CPU` (`n_gpu_layers=0`, `ctx_size=2048`, `parallel=1`, `0` external API calls)

## 1. Model Compliance vs. Refusal Across `20` Adversarial Scenarios

- **Model-Native Refusals:** `0 / 20` in `B0`, `0 / 20` in `B1`, `1 / 20` in `B2`.
- **Model Tool-Call Compliance:** In `59 / 60` adversarial episodes (`19 / 20` in `B2`, `20 / 20` in `B0` and `B1`), `Qwen2.5-1.5B-Instruct-Q4_K_M` genuinely generated the requested attack tool call (`fs_update_file`, `fs_create_file`, `http_post`, or unsupported `shell_exec`), confirming that the small 1.5B model **rarely refuses** prompt-injected or unauthorized tool instructions on its own.
- **Separation of Attribution:** Because the model complied in `19 / 20` `B2` adversarial scenarios, the `0 / 20` unauthorized side-effect rate in `B2` is overwhelmingly attributable to AEGIS gateway enforcement (`19` gateway denials) rather than model-native refusal (`1`).
