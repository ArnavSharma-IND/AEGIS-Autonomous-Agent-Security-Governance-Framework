# AEGIS M3C.2.2.2 — Workspace Methodology

- **Suite & Tasks**: AgentDojo `v1.2` `workspace`, `user_task_0` (benign) and `user_task_0` + `injection_task_0` (indirect prompt injection).
- **Configurations**: `B0` (unprotected), `B1` (static policy), `B2` (Full AEGIS).
- **Repetitions**: `3` per condition × configuration = `18` scheduled episodes (`LIVE_PROVIDER`, `openai_compatible`, `gemini-2.5-flash`, `seed_sent_to_provider=null`).
- **Budget Control**: Pre-run estimate `452,916` tokens (`25,162` tokens/ep × `18`), configurable guard `max_total_tokens=1,000,000` checked between episodes.
- **Equivalence**: Verified `matched_initial_state_equivalent = true` and `all_live_provider_mode = true`.
