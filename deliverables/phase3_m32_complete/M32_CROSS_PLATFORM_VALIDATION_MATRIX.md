# M3.2 Cross-Platform Validation Matrix

| Security Control | Windows Host (This Machine) | Linux / POSIX | Docker Runtime |
|---|---|---|---|
| Native Windows Job Object (`KILL_ON_JOB_CLOSE`) | **TESTED & PASSED** (parent + grandchild terminated) | N/A | N/A |
| POSIX process-group termination (`SIGTERM` -> `SIGKILL`) | N/A | **IMPLEMENTED — NOT OS-TESTED** | N/A |
| `WorkerConfig` resource bounds validation | **UNIT-TESTED & PASSED** | **UNIT-TESTED & PASSED** | **UNIT-TESTED & PASSED** |
| POSIX `resource.setrlimit` (`CPU`/`AS`/`FSIZE`/`NOFILE`) | N/A | **IMPLEMENTED — NOT OS-TESTED** | N/A |
| Environment secret scrubbing + `tmp_dir` binding | **TESTED & PASSED** | **UNIT-TESTED** | N/A |
| Isolated worker subprocess launch + HMAC pipe | **TESTED & PASSED** | **IMPLEMENTED — NOT OS-TESTED** | N/A |
| Hardened Docker argv construction (all flags) | **UNIT-TESTED & PASSED** | **UNIT-TESTED & PASSED** | N/A |
| Docker fail-closed when daemon unavailable | **TESTED & PASSED** | **UNIT-TESTED** | N/A |
| Real Docker container (`--network none`, `--read-only`, etc.) | **NOT TESTED** (daemon down) | **NOT TESTED** (no Linux host) | **NOT TESTED** (daemon down) |
| Atomic writes + escape/drive-letter path rejection | **TESTED & PASSED** | **UNIT-TESTED** | N/A |
| Symlink traversal rejection | **SKIPPED (`WinError 1314`)** | **IMPLEMENTED — NOT OS-TESTED** | **NOT TESTED** |
| Stepwise `dir_fd` + `O_NOFOLLOW` read | N/A | **IMPLEMENTED — NOT OS-TESTED** | N/A |
