# M3.2b — Process Lifecycle & Descendant Termination Report

## Scope
Implemented cross-platform process-tree containment for `SubprocessWorkerLauncher` in:
- `aegis/execution/worker/process_control.py`
- `aegis/execution/worker/worker_launcher.py`

## Windows Implementation (Native Job Object)
- Uses native Win32 `ctypes.windll.kernel32` calls: `CreateJobObjectW`, `SetInformationJobObject`, `OpenProcess`, `AssignProcessToJobObject`, `TerminateJobObject`, and `CloseHandle`.
- Configures `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`0x00002000`) via `_JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
- Added `WindowsJobObject.assign_pid(pid)` using minimal access mask `PROCESS_SET_QUOTA | PROCESS_TERMINATE` (`0x0101`), avoiding reliance on private `Popen._handle`.
- Fails closed on any Job Object creation, configuration, `OpenProcess`, or assignment failure (kills direct worker before re-raising).
- `finally` closes the Job Object handle, instructing the Windows kernel to terminate the worker and all descendants on timeout, crash, cancellation, or normal exit.
- Does **not** rely on or claim equivalence with `taskkill /T /F`.

## POSIX Implementation (Process Group)
- Launches worker with `start_new_session=True` so it leads an isolated process group.
- `terminate_process_group(pid, grace_seconds=0.5)` sends `SIGTERM` to the process group, polls for graceful exit, then escalates to `SIGKILL`.
- **Limitation:** Process groups alone do not contain a descendant that deliberately calls `setsid()`; stronger containment requires cgroups/containers (Docker backend in M3.2d).

## Validation Status
| Control | Status | Evidence |
|---|---|---|
| Windows Job Object `KILL_ON_JOB_CLOSE` descendant kill | **TESTED ON WINDOWS OS** | `test_windows_job_object_terminates_descendant_on_close` PASSED |
| Windows Job Object explicit `terminate()` & closed-handle guard | **TESTED ON WINDOWS OS** | `test_windows_job_object_explicit_terminate_and_reuse_guard` PASSED |
| Real isolated worker subprocess execution (repeated runs) | **TESTED ON WINDOWS OS** | `test_worker_launcher_executes_authorized_read_in_isolated_subprocess` PASSED |
| POSIX `terminate_process_group()` | **IMPLEMENTED — NOT OS-TESTED HERE** | Windows host; requires Linux CI |
