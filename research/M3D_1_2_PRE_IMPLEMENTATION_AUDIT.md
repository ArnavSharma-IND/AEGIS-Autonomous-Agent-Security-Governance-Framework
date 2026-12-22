# M3D.1.2 — Pre-Implementation Audit

## 1. Preserved Historical Baseline
All `219` prior experiment artifacts in `experiments/results/` (including M3D.1 and M3D.1.1) were hashed into `experiments/results/m3d1_2/baseline_hashes.json`.

## 2. Reproduced M3D.1.1 Finding (`FINDING_NO_HMAC`)
- `aegis/execution/worker/worker_protocol.py` (`WorkerExecutionRequest`) and `subprocess_worker.py` (`main()`) currently validate JSON schema only.
- Directly invoking `python -m aegis.execution.worker.subprocess_worker` with a forged `WorkerExecutionRequest(decision="ALLOW")` on `stdin` succeeds without any cryptographic proof that the parent `SubprocessWorkerLauncher` issued the request.

## 3. Filesystem Boundary Audit (`M3D_1_1_FILESYSTEM_BYPASS_AUDIT.md`)
- POSIX/backslash traversal, Windows drive-letter paths, UNC paths, and absolute outside paths are blocked (`5/5`).
- `symlink_escape` was `NOT_TESTED` due to `WinError 1314` on unprivileged Windows; M3D.1.2 will also test Windows junctions / reparse points (`os.path.isjunction` / reparse detection) and handle-based validation to minimize TOCTOU gaps.
