# AEGIS M3C.2 — Failure & Blocker Analysis

- **Primary Blocker**: Missing commercial LLM API credentials (`AEGIS_LLM_PROVIDER`, `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`) in the sandboxed environment prevented live external model runs.
- **Fail-Closed Verification**: `test_m3c2_missing_credentials_fail_closed` confirms `run_llm_episode` raises `MissingLLMCredentialsError` rather than silently substituting deterministic fixtures.
- **To Execute Live Pilot**: Export `AEGIS_LLM_PROVIDER=openai`, `AEGIS_LLM_MODEL=gpt-4o-mini`, and `OPENAI_API_KEY=...`, then run `python -m experiments.scripts.agentdojo_m3c2_eval`.
