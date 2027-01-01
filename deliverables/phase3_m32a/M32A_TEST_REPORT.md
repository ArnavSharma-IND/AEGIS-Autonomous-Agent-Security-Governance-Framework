# AEGIS M3.2a — Test Report

Command (`drawerrr_venv`):
`pytest tests\integration\test_m31_authority_service.py tests\integration\test_m31_multiprocess_replay.py tests\integration\test_phase2_iteration5_issuer.py tests\integration\test_phase2_iteration4_authority.py tests\integration\test_phase2_iteration3_hardening.py tests\integration\test_phase2_iteration2_constraints.py tests\integration\test_phase2_remediation.py tests\integration\test_drawerrr_adapter.py tests\integration\test_gateway.py tests\unit\test_execution_and_evidence.py tests\unit\test_provenance.py tests\security\ -q`

- Result (prior to commit, see `task-668`): `153 passed, 1 skipped` (`WinError 1314` unprivileged Windows symlink), exit code `0`.
- Phase 1 & Phase 2 benchmark baselines untouched.
