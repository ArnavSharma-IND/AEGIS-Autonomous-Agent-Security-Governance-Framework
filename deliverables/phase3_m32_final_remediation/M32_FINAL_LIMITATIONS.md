# M3.2 Final Limitations

1. **Docker live container execution:** Not run on this host because Docker daemon is unavailable (`npipe:////./pipe/docker_engine`). Real worker stdin-frame authentication was executed end-to-end against `subprocess_worker.py` via a stand-in argv hook.
2. **Linux/POSIX runtime:** `os.killpg(pgid, 0)` post-`SIGKILL` verification, `resource.setrlimit` `preexec_fn`, and stepwise `dir_fd` + `O_NOFOLLOW` require Linux CI for native OS verification.
3. **POSIX `setsid()` escape:** Process groups cannot prevent a descendant that deliberately calls `setsid()` from escaping; use cgroups or Docker.
4. **Windows symlink test:** Skipped (`WinError 1314`).
5. **Pre-existing style lint in `subprocess_worker.py`:** Untouched lines have pre-existing E501/SIM118 ruff warnings; all modified files pass `ruff check`.
