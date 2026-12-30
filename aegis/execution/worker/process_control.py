"""Cross-platform process-tree containment for SubprocessToolWorker.

- Windows: Native Job Object via ``ctypes`` with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``.
  Closing the Job Object handle instructs the Windows kernel to terminate the
  worker and all descendant processes assigned to the job.
- POSIX: Process-group termination (``SIGTERM`` -> grace period -> ``SIGKILL``).
  Note: process groups alone do not prevent a descendant that deliberately calls
  ``setsid()`` from escaping; stronger containment requires cgroups/containers.
"""

from __future__ import annotations

import ctypes
import os
import signal
import time
from typing import Any

from aegis.core.exceptions import ExecutionBoundaryError

_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class WindowsJobObject:
    """Native Windows Job Object configured with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise ExecutionBoundaryError("WindowsJobObject is only supported on Windows")
        kernel32: Any = ctypes.windll.kernel32
        self._kernel32 = kernel32
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise ExecutionBoundaryError("CreateJobObjectW failed (fail-closed)")
        self._handle: int | None = int(handle)

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            ctypes.c_void_p(self._handle),
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            self.close()
            raise ExecutionBoundaryError("SetInformationJobObject failed (fail-closed)")

    @property
    def active(self) -> bool:
        return self._handle is not None

    def assign_process(self, proc_handle: int) -> None:
        """Assign an open Windows process handle to this Job Object."""
        if self._handle is None:
            raise ExecutionBoundaryError("Cannot assign process to closed Job Object")
        ok = self._kernel32.AssignProcessToJobObject(
            ctypes.c_void_p(self._handle),
            ctypes.c_void_p(int(proc_handle)),
        )
        if not ok:
            err = int(self._kernel32.GetLastError())
            raise ExecutionBoundaryError(
                f"AssignProcessToJobObject failed with WinError {err} (fail-closed)"
            )

    def assign_pid(self, pid: int) -> None:
        """Open a process by PID with minimal job-assignment rights and assign it."""
        if self._handle is None:
            raise ExecutionBoundaryError("Cannot assign process to closed Job Object")
        # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
        proc_handle = self._kernel32.OpenProcess(0x0101, False, int(pid))
        if not proc_handle:
            err = int(self._kernel32.GetLastError())
            raise ExecutionBoundaryError(
                f"OpenProcess({pid}) failed with WinError {err} (fail-closed)"
            )
        try:
            self.assign_process(int(proc_handle))
        finally:
            self._kernel32.CloseHandle(ctypes.c_void_p(proc_handle))

    def terminate(self, exit_code: int = 1) -> None:
        """Explicitly terminate all processes currently assigned to this Job Object."""
        if self._handle is not None:
            self._kernel32.TerminateJobObject(ctypes.c_void_p(self._handle), int(exit_code))

    def close(self) -> None:
        """Close Job Object handle (triggers KILL_ON_JOB_CLOSE for all descendants)."""
        if self._handle is not None:
            self._kernel32.CloseHandle(ctypes.c_void_p(self._handle))
            self._handle = None

    def __enter__(self) -> WindowsJobObject:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def terminate_process_group(pid: int, *, grace_seconds: float = 0.5) -> None:
    """Terminate a POSIX process group with SIGTERM followed by SIGKILL."""
    if os.name == "nt":
        return
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    if killpg is None:
        return
    try:
        killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    try:
        killpg(pid, sigkill)
    except ProcessLookupError:
        return
