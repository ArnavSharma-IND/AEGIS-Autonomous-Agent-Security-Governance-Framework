# M3D.1.1 — Mutation Test Results

## 1. Controlled Defect Detection (`experiments/results/m3d1_1/mutation_results.json`)
All **4/4** injected defects were detected by independent verification checks without altering historical artifacts:
1. `disable_fs_jail`: Broken `Path.resolve()` without containment check detected escape outside `ws` (`defect_detected_by_independent_check=true`).
2. `disable_request_size_limit`: Oversized `70000`-byte payload detected (`defect_detected_by_independent_check=true`).
3. `tamper_args_post_approval`: Post-approval argument modification caught by `HumanApprovalManager` (`ApprovalIntegrityError`).
4. `exceed_max_records_output`: Output exceeding `max_records=1` caught by `ExecutionVerifier.verify()`.
