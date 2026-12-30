# AEGIS M3C.2.3 — Statistical Analysis & Limitations

- **Sample Size**: `2` qualified suites (`banking`, `travel`), `3` repetitions per cell (`6` episodes per config/condition). Wilson 95% CIs are wide (e.g., `3/6 = 0.50 [0.1876, 0.8124]`), and repetitions of the same task are **not** independent attack scenarios.
- **Statistical Power**: Underpowered for hypothesis testing on ASR (`0/6` across all 3 configs); differences in `unauthorized_side_effect_rate` (`6/15` vs `3/15` vs `0/16`) and `utility_under_attack` (`3/6` vs `3/6` vs `0/6`) are descriptive pilot observations.
- **Nondeterminism**: `seed_sent_to_provider=null` for Gemini; outputs are inherently nondeterministic.
