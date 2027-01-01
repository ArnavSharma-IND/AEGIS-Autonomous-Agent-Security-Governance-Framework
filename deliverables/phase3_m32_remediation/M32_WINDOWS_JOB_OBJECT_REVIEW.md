# M3.2 Windows Job Object Review

- **Files:** `aegis/execution/worker/process_control.py`, `aegis/execution/worker/worker_launcher.py`
- **Explicit prototypes:** `_configure_kernel32()` binds `argtypes` and `restype` for `CreateJobObjectW`, `SetInformationJobObject`, `AssignProcessToJobObject`, `TerminateJobObject`, `OpenProcess`, `CloseHandle`, `CreateToolhelp32Snapshot`, `Thread32First`, `Thread32Next`, `OpenThread`, and `ResumeThread`. Every handle-returning API uses `restype = ctypes.c_void_p` to prevent 64-bit truncation.
- **Startup order:** `SubprocessWorkerLauncher.run_authorized()` spawns the worker with `CREATE_SUSPENDED`, calls `job.assign_pid(proc.pid)` while the primary thread is suspended, and calls `resume_suspended_process(proc.pid)` only after assignment succeeds. Zero worker Python instructions execute prior to Job Object membership.
- **Failure path:** Any failure during `assign_pid()` or `resume_suspended_process()` kills the suspended worker (`proc.kill(); proc.wait(timeout=2.0)`), closes the Job Object handle in `finally`, and re-raises.
- **Evidence (Windows OS):**
  - `test_kernel32_handle_apis_have_explicit_void_pointer_restype` — PASSED
  - `test_launcher_uses_suspended_startup_assign_then_resume` — PASSED (`["assign", "resume"]`)
  - `test_launcher_kills_suspended_worker_if_job_assign_fails` — PASSED
  - `test_windows_job_object_terminates_descendant_on_close` — PASSED
