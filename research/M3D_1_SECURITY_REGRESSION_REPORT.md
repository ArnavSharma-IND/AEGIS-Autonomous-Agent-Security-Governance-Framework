# M3D.1 — Adversarial & Security Regression Report

## 1. 20-Case Adversarial Suite (`experiments/results/m3d1/adversarial_results.json`)
All **20/20** adversarial tests passed across FS traversal, secret isolation, timeout, crash, malformed output, unauthorized HTTP host, redirect blocking, unapproved POST, worker request tampering, approval replay, post-approval modification, non-overridable policy `DENY`, direct worker invocation without authorization (`WorkerAuthorizationError`), duplicate HTTP execution, partial side effect before crash, post-seal registry mutation, and independent HTTP state reconciliation.

## 2. Historical Artifact Preservation (`artifact_integrity_report.json`)
All **207/207** prior artifacts in `experiments/results/m3d1/baseline_hashes.json` remained completely unchanged (`0` missing, `0` mismatches).
