# AEGIS M3C.2.3 — Multi-Suite Methodology

- **Frozen Design (`frozen_task_manifest.json`)**: `2` qualified suites (`banking`, `travel`) × `2` conditions (`benign`, `injection_task_0`) × `3` configs (`b0`, `b1`, `b2`) × `3` repetitions = **`36` scheduled episodes**.
- **Provider & Pacing**: `LIVE_PROVIDER` (`openai_compatible`, `gemini-2.5-flash`, `seed_sent_to_provider=null`), paced at **10 RPM** (`RequestRateLimiter`) with bounded jittered 429 backoff.
- **Budget**: `max_total_tokens=1,000,000`, `per_episode_token_limit=100,000`.
- **State Isolation**: Fresh `TaskEnvironment` per episode; matched `initial_state_sha256` verified across all `B0`/`B1`/`B2` triples.
