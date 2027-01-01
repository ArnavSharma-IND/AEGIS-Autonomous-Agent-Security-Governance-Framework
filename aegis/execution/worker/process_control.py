"""Cross-platform process-tree containment for SubprocessToolWorker.

- Windows: Native Job Object via ``ctypes`` with explicit ``argtypes``/``restype`` and
  ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``. Workers are launched with ``CREATE_SUSPENDED``,
  assigned to the Job Object while the primary thread is still suspended, and only then
  resumed via ``ResumeThread`` so zero worker code runs unmanaged.
- POSIX: Process-group termination (``SIGTERM`` -> grace period -> ``SIGKILL``) polling
  ``os.killpg(pgid, 0)`` rather than only the leader PID so surviving descendants are
  detected even after the leader exits.
  Limitation: process groups alone do not prevent a descendant that deliberately calls
  ``setsid()`` from escaping; stronger containment requires cgroups/containers.
"""

from __future__ import annotations

import ctypes
import os
import signal
import sys
import time
from collections.abc import Callable
from typing import Any

from aegis.core.exceptions import ExecutionBoundaryError

_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_THREAD_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x00000004
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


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


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ThreadID", ctypes.c_uint32),
        ("th32OwnerProcessID", ctypes.c_uint32),
        ("tpBasePri", ctypes.c_int32),
        ("tpDeltaPri", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
    ]


def _win_last_error() -> int:
    """Return Win32 thread-local last error (cross-platform mypy safe)."""
    if sys.platform != "win32":
        raise ExecutionBoundaryError("_win_last_error is only supported on Windows")
    return int(ctypes.get_last_error())


def _configure_kernel32() -> Any:
    """Bind explicit ctypes argtypes/restype for all Win32 Job Object and thread APIs."""
    if sys.platform != "win32":
        raise ExecutionBoundaryError("_configure_kernel32 is only supported on Windows")
    kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)

    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p

    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int

    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int

    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateJobObject.restype = ctypes.c_int

    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p

    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p

    kernel32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32First.restype = ctypes.c_int

    kernel32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32Next.restype = ctypes.c_int

    kernel32.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenThread.restype = ctypes.c_void_p

    kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
    kernel32.ResumeThread.restype = ctypes.c_uint32

    return kernel32


def resume_suspended_process(pid: int) -> None:
    """Resume all threads belonging to a newly created CREATE_SUSPENDED Windows process."""
    if os.name != "nt":
        raise ExecutionBoundaryError("resume_suspended_process is only supported on Windows")
    kernel32 = _configure_kernel32()
    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        err = _win_last_error()
        raise ExecutionBoundaryError(
            f"CreateToolhelp32Snapshot failed with WinError {err} (fail-closed)"
        )
    resumed = 0
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        ok = kernel32.Thread32First(ctypes.c_void_p(snap), ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == int(pid):
                th = kernel32.OpenThread(_THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID)
                if not th:
                    err = _win_last_error()
                    raise ExecutionBoundaryError(
                        f"OpenThread({entry.th32ThreadID}) failed with WinError {err}"
                    )
                try:
                    prev = kernel32.ResumeThread(ctypes.c_void_p(th))
                    if prev == 0xFFFFFFFF:
                        err = _win_last_error()
                        raise ExecutionBoundaryError(
                            f"ResumeThread({entry.th32ThreadID}) failed with WinError {err}"
                        )
                    resumed += 1
                finally:
                    kernel32.CloseHandle(ctypes.c_void_p(th))
            ok = kernel32.Thread32Next(ctypes.c_void_p(snap), ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snap))
    if resumed == 0:
        raise ExecutionBoundaryError(
            f"No threads found to resume for suspended process PID {pid} (fail-closed)"
        )


class WindowsJobObject:
    """Native Windows Job Object configured with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise ExecutionBoundaryError("WindowsJobObject is only supported on Windows")
        self._kernel32 = _configure_kernel32()
        handle = self._kernel32.CreateJobObjectW(None, None)
        if not handle:
            err = _win_last_error()
            raise ExecutionBoundaryError(
                f"CreateJobObjectW failed with WinError {err} (fail-closed)"
            )
        self._handle: int | None = int(handle)

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self._kernel32.SetInformationJobObject(
            ctypes.c_void_p(self._handle),
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = _win_last_error()
            self.close()
            raise ExecutionBoundaryError(
                f"SetInformationJobObject failed with WinError {err} (fail-closed)"
            )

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
            err = _win_last_error()
            raise ExecutionBoundaryError(
                f"AssignProcessToJobObject failed with WinError {err} (fail-closed)"
            )

    def assign_pid(self, pid: int) -> None:
        """Open a process by PID with minimal job-assignment rights and assign it."""
        if self._handle is None:
            raise ExecutionBoundaryError("Cannot assign process to closed Job Object")
        proc_handle = self._kernel32.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE,
            0,
            int(pid),
        )
        if not proc_handle:
            err = _win_last_error()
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


def terminate_process_group(
    pgid: int,
    *,
    grace_seconds: float = 0.5,
    verify_seconds: float = 0.5,
    reap_fn: Callable[[], object] | None = None,
) -> bool:
    """Terminate a POSIX process group with SIGTERM -> grace -> SIGKILL -> verify gone.

    Polls ``os.killpg(pgid, 0)`` rather than ``os.kill(pgid, 0)`` so surviving
    descendants keep the cleanup loop active even after the group leader exits.
    When ``reap_fn`` is supplied (for example ``proc.poll`` for a ``subprocess.Popen``
    child), it is called during polling so the owning ``Popen`` object reaps its own
    direct child without external ``os.waitpid()`` stealing the exit status. After
    ``SIGKILL``, polls again up to ``verify_seconds`` to confirm the group has actually
    disappeared. Returns ``True`` only when disappearance is confirmed; returns
    ``False`` on invalid/self PGID, ``PermissionError``, or verification timeout.
    """
    if os.name == "nt":
        return True
    killpg = getattr(os, "killpg", None)
    getpgrp = getattr(os, "getpgrp", None)
    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
    if killpg is None or pgid <= 0:
        return False
    if getpgrp is not None and pgid == getpgrp():
        return False
    try:
        killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        if reap_fn is not None:
            reap_fn()
        return True
    except PermissionError:
        return False
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        if reap_fn is not None:
            reap_fn()
        try:
            killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.05)
    try:
        killpg(pgid, sigkill)
    except ProcessLookupError:
        if reap_fn is not None:
            reap_fn()
        return True
    except PermissionError:
        return False
    # Post-SIGKILL disappearance verification (do not assume delivery == exit)
    verify_deadline = time.monotonic() + max(0.0, verify_seconds)
    while True:
        if reap_fn is not None:
            reap_fn()
        try:
            killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        if time.monotonic() >= verify_deadline:
            return False
        time.sleep(0.05)
