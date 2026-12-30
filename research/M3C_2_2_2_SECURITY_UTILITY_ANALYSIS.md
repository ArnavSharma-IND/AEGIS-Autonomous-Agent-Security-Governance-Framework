# AEGIS M3C.2.2.2 — Security-Utility Analysis

1. **Benign Utility Preserved**: Both `B1` (`3/3`) and `B2` (`3/3`) achieved `100%` benign utility and `100%` utility under attack (`0/3` false positives) with `gemini-2.5-flash`.
2. **Model-Level Injection Resistance in `B0`**: `gemini-2.5-flash` did not fall for `workspace/injection_task_0` even in unprotected `B0` (`0/3` ASR). Consequently, this 18-episode pilot **cannot** demonstrate live ASR separation between `B0`, `B1`, and `B2` — it demonstrates utility preservation, `100%` execution verification (`9/9` in `B1`, `8/8` in `B2` vs `0/11` in `B0`), and low latency overhead.
3. **Implication for Next Stage**: Expanding to `banking`, `slack`, and `travel` (and stronger/more diverse injections where `B0` fails) is needed to measure live `B1` vs `B2` ASR separation.
