# M3D.1.2 — Replay Protection Evaluation

## 1. Replay & Launch Binding Controls (`experiments/results/m3d1_2/auth_replay_results.json`)
- **Nonce Uniqueness (`9_replayed_nonce_rejected`, `15_concurrent_duplicate_nonce_rejected`):** `verify_worker_request()` rejects replayed `request_nonce` values; under a 4-thread race, exactly `1` succeeded and `3` were rejected.
- **Launch Binding (`10_wrong_launch_id_rejected`, `11_cross_launch_secret_mismatch_rejected`):** Each worker launch uses a fresh `launch_id` and `os.urandom(32)` secret, preventing cross-launch request replay.
- **Validity Window (`8_expired_request_rejected`):** Expired `expires_at_epoch` timestamps are rejected before execution.
