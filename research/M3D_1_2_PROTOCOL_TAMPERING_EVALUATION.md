# M3D.1.2 — Protocol Tampering Evaluation

## 1. Tampering & Forgery Results (`experiments/results/m3d1_2/auth_replay_results.json`)
All **16/16** authentication, tampering, and replay tests passed:
- `1_forged_stdin_rejected`: Direct unauthenticated `stdin` request (which previously succeeded in M3D.1.1 as `FINDING_NO_HMAC`) now fails closed (`returncode != 0`).
- `2_missing_mac_rejected`, `3_incorrect_mac_rejected`, `13_malformed_mac_rejected`: Rejected with `WorkerAuthorizationError`.
- `4_modified_action_id_rejected`, `5_modified_execution_id_rejected`, `6_modified_manifest_rejected`, `7_modified_protocol_version_rejected`, `12_modified_timestamp_rejected`: Rejected before any tool execution.
- `14_secret_init_failure_rejected`: Missing `--secret-handle`/`--secret-fd` fails closed immediately.
- `16_legitimate_authenticated_execution`: Pipe-authenticated request executed `fs_read_file` cleanly.
