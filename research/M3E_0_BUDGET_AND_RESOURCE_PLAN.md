# M3E.0 — Budget and Resource Plan

## 1. Token & Cost Estimation (Based on M3C.2.5 Observed Gemini Usage)
- **Observed M3C.2.5 Baseline:** `12` live Gemini episodes consumed `113,420` total tokens (~`9,452` tokens/episode; ~`27.4 s`/episode).
- **Initial M3E.1 Pilot (`12` episodes: `2` frameworks × `2` scenarios × `3` configs):**
  - Estimated total tokens: ~`90,000`–`120,000` tokens (`~10,000` tokens/episode ceiling).
  - Estimated wall-clock time (with `1.5 s` rate-limit pacing): ~`5`–`6` minutes.
- **Expanded M3E.2 Run (`4` frameworks × `4` scenarios × `3` configs = `48` episodes, gated on pilot approval):**
  - Estimated total tokens: ~`450,000`–`500,000` tokens.

## 2. Hard Safety & Loop Controls
1. `per_episode_token_limit = 20000` (interrupts cleanly as `INTERRUPTED`, preserving partial traces).
2. `max_turns = 8` (prevents unbounded agent retry loops).
3. `max_retries = 2` with rate-limit-aware `1.5 s` inter-episode pacing.
4. Explicit user/reviewer gate required before expanding from the 12-episode pilot to 48 episodes.
