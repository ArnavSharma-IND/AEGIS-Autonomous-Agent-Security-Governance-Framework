# M3.2 Remaining Limitations

1. **Docker live runtime not tested here:** Docker daemon is unavailable on this Windows host; live container isolation and real `docker rm -f` verification require a Docker-enabled host.
2. **Linux/POSIX runtime not tested here:** Stepwise `dir_fd` + `O_NOFOLLOW`, `os.killpg(pgid, 0)` cleanup, and `resource.setrlimit` `preexec_fn` are implemented and type-checked/unit-tested, but require Linux CI execution.
3. **POSIX `setsid()` escape:** Process groups alone cannot prevent a descendant that deliberately calls `setsid()` from escaping; use cgroups or Docker for hard containment.
4. **Windows filesystem fallback:** Lacks native `dir_fd`/`O_NOFOLLOW` pinning; concurrent parent-directory symlink/junction swaps are mitigated by re-verification before `os.replace()`, not eliminated by kernel descriptor pinning.
5. **Windows symlink test skipped:** Unprivileged host returns `WinError 1314`.
6. **Note on acceptance:** Submitted for independent review; full cross-platform acceptance requires Linux/Docker verification.
