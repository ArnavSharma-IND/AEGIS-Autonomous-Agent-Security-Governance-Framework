# M3.2 POSIX Process-Group Cleanup Review

- **Files:** `aegis/execution/worker/process_control.py`, `aegis/execution/worker/worker_launcher.py`
- **Fix:** `terminate_process_group(pgid, grace_seconds=0.5)` now polls `os.killpg(pgid, 0)` instead of `os.kill(pgid, 0)`, so surviving descendants keep the cleanup loop active even after the group leader exits.
- **Safety checks:** Refuses `pgid <= 0` and refuses `pgid == os.getpgrp()`. Handles `ProcessLookupError` (returns `True`) and `PermissionError` (returns `False`) safely.
- **Caller lifecycle:** `SubprocessWorkerLauncher.run_authorized()` calls `terminate_process_group(proc.pid)` in `finally` on POSIX even when `proc.poll() is not None`.
- **Known limitation:** Descendants that deliberately call `setsid()` escape POSIX process groups; stronger containment requires cgroups or the Docker backend.
- **Evidence:** Unit-tested with mocked `os.killpg`/`os.getpgrp` on Windows host (`test_terminate_process_group_*` — 3/3 PASSED). Real Linux OS execution still requires Linux CI.
