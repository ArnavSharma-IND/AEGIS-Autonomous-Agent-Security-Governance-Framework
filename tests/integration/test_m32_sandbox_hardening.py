"""Comprehensive M3.2b-M3.2f sandbox hardening and regression tests.

Distinguishes clearly between:
- Native Windows OS tests executed directly on this host (WindowsJobObject, env scrubbing,
  MockSandbox atomic writes & path traversal rejection).
- Unit tests of POSIX/Docker command & policy construction (always executed).
- Runtime Docker / Linux / symlink tests that skip cleanly when unavailable on this host.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from aegis.core.action import AuthorizedAction
from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.execution.docker_sandbox import (
    DockerSandboxConfig,
    DockerSandboxRunner,
    build_hardened_docker_command,
    docker_available,
)
from aegis.execution.sandbox import MockSandbox
from aegis.execution.worker.process_control import WindowsJobObject
from aegis.execution.worker.worker_config import WorkerConfig
from aegis.execution.worker.worker_launcher import SubprocessWorkerLauncher


def _pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID appears alive."""
    if os.name == "nt":
        import ctypes

        process_query_limited_info = 0x1000
        still_active = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(process_query_limited_info, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            ok = kernel32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
            return bool(ok and code.value == still_active)
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _make_authorized_read(rel_path: str = "note.txt") -> AuthorizedAction:
    return AuthorizedAction(
        authorization_id="auth-m32-1",
        action_id="act-m32-1",
        trace_id="trace-m32-1",
        action_hash="a" * 64,
        decision=EnforcementDecisionType.ALLOW,
        policy_id="pol-m32",
        reason="m32 sandbox validation test",
        approved_tool_name="fs_read_file",
        approved_operation=OperationType.READ,
        approved_resource=rel_path,
        approved_arguments={"path": rel_path},
    )


# ---------------------------------------------------------------------------
# M3.2b: Process Lifecycle & Windows Job Object Descendant Termination
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Native Windows Job Object test requires Windows")
def test_windows_job_object_terminates_descendant_on_close(tmp_path: Path) -> None:
    """Closing a WindowsJobObject with KILL_ON_JOB_CLOSE kills parent AND grandchild."""
    pid_file = tmp_path / "child.pid"
    grandchild_code = "import time; time.sleep(60)"
    parent_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', {grandchild_code!r}]); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(60)"
    )

    job = WindowsJobObject()
    assert job.active is True
    proc = subprocess.Popen([sys.executable, "-c", parent_code])
    try:
        job.assign_process(int(proc._handle))
        deadline = time.monotonic() + 5.0
        child_pid_text = ""
        while time.monotonic() < deadline:
            if pid_file.exists():
                child_pid_text = pid_file.read_text(encoding="utf-8").strip()
                if child_pid_text:
                    break
            time.sleep(0.05)
        assert child_pid_text, "Parent worker failed to spawn descendant process"
        child_pid = int(child_pid_text)
        assert _pid_alive(child_pid) is True
    finally:
        # Closing the handle MUST terminate both parent and descendant via KILL_ON_JOB_CLOSE
        job.close()
        assert job.active is False

    proc.wait(timeout=5.0)
    # Give kernel a brief window to reap descendant entry from process table
    deadline = time.monotonic() + 3.0
    while _pid_alive(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _pid_alive(child_pid) is False, f"Descendant PID {child_pid} survived Job Object close"


@pytest.mark.skipif(os.name != "nt", reason="Native Windows Job Object test requires Windows")
def test_windows_job_object_explicit_terminate_and_reuse_guard() -> None:
    """Explicit terminate() works and assigning to a closed Job Object fails closed."""
    with WindowsJobObject() as job:
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        job.assign_process(int(proc._handle))
        job.terminate(exit_code=7)
        rc = proc.wait(timeout=5.0)
        assert rc == 7
    with pytest.raises(ExecutionBoundaryError, match="closed Job Object"):
        job.assign_process(0)


# ---------------------------------------------------------------------------
# M3.2c: Resource Configuration & Environment Sanitization
# ---------------------------------------------------------------------------


def test_worker_config_validates_resource_bounds(tmp_path: Path) -> None:
    cfg = WorkerConfig(
        workspace_root=tmp_path,
        timeout_seconds=2.0,
        max_cpu_seconds=5,
        max_memory_bytes=64 * 1024 * 1024,
        max_file_bytes=1024 * 1024,
        max_open_fds=64,
        max_pids=16,
        tmp_dir=tmp_path / "tmp",
    )
    assert cfg.max_cpu_seconds == 5
    assert cfg.max_memory_bytes == 64 * 1024 * 1024
    assert cfg.max_pids == 16

    with pytest.raises(ValueError):
        WorkerConfig(workspace_root=tmp_path, max_cpu_seconds=0)
    with pytest.raises(ValueError):
        WorkerConfig(workspace_root=tmp_path, max_memory_bytes=1024)
    with pytest.raises(ValueError):
        WorkerConfig(workspace_root=tmp_path, max_pids=0)


def test_worker_launcher_scrubs_secrets_and_binds_tmp_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_SUPER_SECRET", "top-secret-token")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    tmp_dir = tmp_path / "worker_tmp"
    cfg = WorkerConfig(workspace_root=tmp_path, tmp_dir=tmp_dir)
    launcher = SubprocessWorkerLauncher(cfg)

    env = launcher._scrubbed_env()
    assert "AEGIS_SUPER_SECRET" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert env["PYTHONNOUSERSITE"] == "1"
    assert env["TMP"] == str(tmp_dir)
    assert env["TEMP"] == str(tmp_dir)
    assert env["TMPDIR"] == str(tmp_dir)


def test_worker_launcher_executes_authorized_read_in_isolated_subprocess(tmp_path: Path) -> None:
    """Repeated real subprocess executions succeed and leave clean state."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "note.txt").write_text("hello-m32", encoding="utf-8")
    cfg = WorkerConfig(workspace_root=ws, timeout_seconds=5.0, tmp_dir=tmp_path / "tmp")
    (tmp_path / "tmp").mkdir()
    launcher = SubprocessWorkerLauncher(cfg)

    for _ in range(2):
        resp = launcher.run_authorized(
            _make_authorized_read("note.txt"),
            principal_id="alice",
            session_id="sess-m32",
        )
        assert resp.status == "COMPLETED"
        assert "hello-m32" in str(resp.output)


# ---------------------------------------------------------------------------
# M3.2d: Hardened Docker Sandbox Command Construction & Fail-Closed Runner
# ---------------------------------------------------------------------------


def test_build_hardened_docker_command_contains_required_flags(tmp_path: Path) -> None:
    cfg = DockerSandboxConfig(
        image="aegis-worker:test",
        workspace_dir=tmp_path,
        user="65534:65534",
        cpus=0.5,
        memory="128m",
        pids_limit=32,
        tmpfs_size="32m",
        writable_workspace=False,
    )
    argv = build_hardened_docker_command(
        cfg, ["python3", "-c", "print(1)"], container_name="aegis-sb-test"
    )
    assert argv[:2] == ["docker", "run"]
    assert "--rm" in argv
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert "--read-only" in argv
    assert "--cap-drop" in argv and argv[argv.index("--cap-drop") + 1] == "ALL"
    assert (
        "--security-opt" in argv
        and argv[argv.index("--security-opt") + 1] == "no-new-privileges"
    )
    assert "--user" in argv and argv[argv.index("--user") + 1] == "65534:65534"
    assert "--cpus" in argv and argv[argv.index("--cpus") + 1] == "0.5"
    assert "--memory" in argv and argv[argv.index("--memory") + 1] == "128m"
    assert "--pids-limit" in argv and argv[argv.index("--pids-limit") + 1] == "32"
    tmpfs_val = argv[argv.index("--tmpfs") + 1]
    assert "noexec" in tmpfs_val and "nosuid" in tmpfs_val and "nodev" in tmpfs_val
    mount_val = argv[argv.index("--mount") + 1]
    assert mount_val.endswith(",readonly")
    assert "docker.sock" not in " ".join(argv)


def test_build_hardened_docker_command_rejects_empty_command(tmp_path: Path) -> None:
    cfg = DockerSandboxConfig(image="aegis-worker:test", workspace_dir=tmp_path)
    with pytest.raises(ExecutionBoundaryError, match="non-empty list"):
        build_hardened_docker_command(cfg, [], container_name="aegis-sb-empty")


def test_docker_sandbox_runner_fails_closed_when_unavailable(tmp_path: Path) -> None:
    cfg = DockerSandboxConfig(image="aegis-worker:test", workspace_dir=tmp_path)
    runner = DockerSandboxRunner(cfg)
    with (
        patch("aegis.execution.docker_sandbox.docker_available", return_value=False),
        pytest.raises(ExecutionBoundaryError, match="refusing insecure host fallback"),
    ):
        runner.run(["echo", "hi"])


@pytest.mark.skipif(not docker_available(), reason="Docker daemon unavailable on this host")
def test_docker_sandbox_runner_real_execution(tmp_path: Path) -> None:
    cfg = DockerSandboxConfig(image="alpine:3.20", workspace_dir=tmp_path, timeout_seconds=10.0)
    runner = DockerSandboxRunner(cfg)
    res = runner.run(["echo", "aegis-docker-ok"])
    assert res.returncode == 0
    assert "aegis-docker-ok" in res.stdout


# ---------------------------------------------------------------------------
# M3.2e: Filesystem & Symlink Security
# ---------------------------------------------------------------------------


def test_sandbox_write_atomic_and_open_safe_read(tmp_path: Path) -> None:
    sb = MockSandbox(tmp_path / "sb")
    out = sb.write_file_atomic("nested/data.txt", "atomic-content-v1")
    assert out.exists()
    assert sb.open_safe_read("nested/data.txt") == "atomic-content-v1"
    # Overwrite atomically and ensure no leftover temp files remain
    sb.write_file_atomic("nested/data.txt", "atomic-content-v2")
    assert sb.open_safe_read("nested/data.txt") == "atomic-content-v2"
    leftovers = [p.name for p in out.parent.iterdir() if p.name.startswith(".aegis_tmp_")]
    assert leftovers == []


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "nested/../../outside.txt",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "",
        "   ",
    ],
)
def test_sandbox_open_safe_read_rejects_escape_paths(tmp_path: Path, bad_path: str) -> None:
    sb = MockSandbox(tmp_path / "sb")
    with pytest.raises(ExecutionBoundaryError):
        sb.open_safe_read(bad_path)


def test_sandbox_symlink_rejection(tmp_path: Path) -> None:
    sb = MockSandbox(tmp_path / "sb")
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-read", encoding="utf-8")
    link = sb.root / "evil_link.txt"
    try:
        os.symlink(outside, link)
    except OSError as exc:
        pytest.skip(f"Symlink creation not permitted on this host: {exc}")

    with pytest.raises(ExecutionBoundaryError, match="[Ss]ymlink"):
        sb.open_safe_read("evil_link.txt")
    with pytest.raises(ExecutionBoundaryError, match="[Ss]ymlink"):
        sb.write_file_atomic("evil_link.txt", "overwrite")
