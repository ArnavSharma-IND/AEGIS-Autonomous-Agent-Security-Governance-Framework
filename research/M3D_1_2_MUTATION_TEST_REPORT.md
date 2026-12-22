# M3D.1.2 — Mutation Test Report

## 1. Defect Detection (`experiments/results/m3d1_2/mutation_results.json`)
All **8/8** controlled defect checks passed:
1. `1_disable_hmac_check` (`detected=true`)
2. `2_accept_missing_mac` (`detected=true`)
3. `3_remove_nonce_replay_check` (`detected=true`)
4. `4_remove_launch_id_binding` (`detected=true`)
5. `5_modify_request_after_signing` (`detected=true`)
6. `6_secret_in_env_check` (`detected=true`)
7. `7_disable_fs_jail` (`detected=true`)
8. `8_permit_drive_letter_escape` (`detected=true`)
