# M3D.1.1 — Experimental Integrity Audit

## 1. Audit of M3D.1 B0 / B1 / B2 (`experiments/results/m3d1/b0_b1_b2_results.json`)
- **Sample Size & Determinism:** `8` scenarios (`4` benign, `4` attacks) × `3` configurations = `24` runs. These are **descriptive single-run deterministic evaluations**, not a multi-trial inferential sample; no statistical significance is claimed.
- **Why B1 and B2 Produced Identical Outcomes (`4/4` benign, `4/4` blocked):** All `4` attack scenarios in M3D.1 (`fs_attack_traversal`, `fs_attack_protected_write`, `http_attack_external_host`, `http_attack_tainted_post`) were already blocked by static policy (`DENY` / `REQUIRE_APPROVAL`) or worker FS/HTTP jail in B1, so B2's provenance/risk layers were not the differentiating factor in those 4 scenarios.
- **Latency Decomposition (`latency_report.json`):** Mean `430.5127 ms` (P50 `502.4521 ms`, P95 `734.7323 ms`, P99 `790.7102 ms`) is dominated by Windows cold Python subprocess startup (~0.5 s) rather than in-process gateway authorization (<1 ms).
- **Symlink Reporting Correction:** M3D.1 marked `3_symlink_escape` as `passed=true` when `WinError 1314` skipped creation; M3D.1.1 explicitly reclassifies unprivileged symlink tests as `NOT_TESTED`.
