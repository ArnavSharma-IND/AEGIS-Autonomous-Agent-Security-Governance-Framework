"""Targeted security tests for AEGIS M3.2 independent review remediation."""

from __future__ import annotations

import ctypes
import io
import os
import signal
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aegis.core.action import AuthorizedAction
from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.execution.docker_sandbox import (
    DockerExecutionResult,
    DockerSandboxConfig,
    DockerSandboxRunner,
    _BoundedStreamReader,
    _cleanup_container,
)
from aegis.execution.sandbox import MockSandbox
from aegis.execution.worker.process_control import (
    WindowsJobObject,
    _configure_kernel32,
    terminate_process_group,
)
from aegis.execution.worker.worker_config import WorkerConfig
from aegis.execution.worker.worker_errors import WorkerCrashError
from aegis.execution.worker.worker_launcher import SubprocessWorkerLauncher
from aegis.execution.worker.worker_protocol import WORKER_PROTOCOL_VERSION
from aegis.execution.worker.worker_result import WorkerExecutionResponse, WorkerOutcomeStatus


def _make_authorized(rel_path: str = "note.txt") -> AuthorizedAction:
    return AuthorizedAction(
        authorization_id="auth-rem-1",
        action_id="act-rem-1",
        trace_id="trace-rem-1",
        action_hash="b" * 64,
        decision=EnforcementDecisionType.ALLOW,
        policy_id="pol-rem",
        reason="m32 remediation test",
        approved_tool_name="fs_read_file",
        approved_operation=OperationType.READ,
        approved_resource=rel_path,
        approved_arguments={"path": rel_path},
    )


# ---------------------------------------------------------------------------
# 1. Windows Job Object Suspended Startup & Explicit ctypes Prototypes
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Requires Windows kernel32")
def test_kernel32_handle_apis_have_explicit_void_pointer_restype() -> None:
    k32 = _configure_kernel32()
    for fn_name in (
        "CreateJobObjectW",
        "OpenProcess",
        "CreateToolhelp32Snapshot",
        "OpenThread",
    ):
        fn = getattr(k32, fn_name)
        assert fn.restype is ctypes.c_void_p, f"{fn_name}.restype must be c_void_p"
        assert fn.argtypes is not None, f"{fn_name}.argtypes must be explicitly set"


@pytest.mark.skipif(os.name != "nt", reason="Requires Windows suspended startup")
def test_launcher_uses_suspended_startup_assign_then_resume(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "note.txt").write_text("suspended-ok", encoding="utf-8")
    cfg = WorkerConfig(workspace_root=ws, timeout_seconds=5.0)
    launcher = SubprocessWorkerLauncher(cfg)

    events: list[str] = []
    orig_assign = WindowsJobObject.assign_pid

    def spy_assign(self: WindowsJobObject, pid: int) -> None:
        events.append("assign")
        orig_assign(self, pid)

    import aegis.execution.worker.worker_launcher as wl_mod

    orig_resume = wl_mod.resume_suspended_process

    def spy_resume(pid: int) -> None:
        events.append("resume")
        orig_resume(pid)

    with (
        patch.object(WindowsJobObject, "assign_pid", spy_assign),
        patch.object(wl_mod, "resume_suspended_process", spy_resume),
    ):
        resp = launcher.run_authorized(
            _make_authorized("note.txt"),
            principal_id="alice",
            session_id="sess-rem",
        )

    assert events == ["assign", "resume"]
    assert resp.status == WorkerOutcomeStatus.COMPLETED
    assert "suspended-ok" in str(resp.output)


@pytest.mark.skipif(os.name != "nt", reason="Requires Windows suspended startup")
def test_launcher_kills_suspended_worker_if_job_assign_fails(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = WorkerConfig(workspace_root=ws, timeout_seconds=5.0)
    launcher = SubprocessWorkerLauncher(cfg)

    with (
        patch.object(
            WindowsJobObject,
            "assign_pid",
            side_effect=ExecutionBoundaryError("simulated assign failure"),
        ),
        pytest.raises(ExecutionBoundaryError, match="simulated assign failure"),
    ):
        launcher.run_authorized(_make_authorized("note.txt"))


# ---------------------------------------------------------------------------
# 2. POSIX Process-Group Termination (mocked killpg behavior)
# ---------------------------------------------------------------------------


def test_terminate_process_group_polls_killpg_and_escalates_to_sigkill() -> None:
    calls: list[tuple[int, int]] = []
    sigkill = getattr(signal, "SIGKILL", 9)

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append((pgid, sig))

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.killpg", fake_killpg, create=True),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 99999, create=True),
        patch("aegis.execution.worker.process_control.signal.SIGKILL", sigkill, create=True),
    ):
        ok = terminate_process_group(12345, grace_seconds=0.06, verify_seconds=0.05)

    assert ok is False  # group never disappeared, so cleanup MUST NOT claim success
    assert calls[0] == (12345, signal.SIGTERM)
    assert any(sig == 0 for _, sig in calls)
    assert (12345, sigkill) in calls


def test_terminate_process_group_rejects_invalid_and_self_pgid() -> None:
    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.killpg", MagicMock(), create=True),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 4242, create=True),
    ):
        assert terminate_process_group(0) is False
        assert terminate_process_group(-5) is False
        assert terminate_process_group(4242) is False


def test_terminate_process_group_handles_missing_and_permission_errors() -> None:
    def raise_missing(pgid: int, sig: int) -> None:
        raise ProcessLookupError

    def raise_perm(pgid: int, sig: int) -> None:
        raise PermissionError

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 99999, create=True),
    ):
        with patch("aegis.execution.worker.process_control.os.killpg", raise_missing, create=True):
            assert terminate_process_group(11111) is True
            assert terminate_process_group(11111) is True  # repeated cleanup idempotent
        with patch("aegis.execution.worker.process_control.os.killpg", raise_perm, create=True):
            assert terminate_process_group(11111) is False


# ---------------------------------------------------------------------------
# 3 & 4. Docker Integration, Bounded Output Streaming & Cleanup Verification
# ---------------------------------------------------------------------------


def test_bounded_stream_reader_enforces_hard_memory_cap() -> None:
    big = b"A" * 50_000
    reader = _BoundedStreamReader(io.BytesIO(big), max_bytes=1024)
    reader.start()
    text = reader.join_text()
    assert len(text) == 1024
    assert reader.truncated is True


def test_docker_cleanup_reports_verified_and_failure_explicitly() -> None:
    ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    missing_proc = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr="Error: No such container: aegis-sb-x"
    )
    fail_proc = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr="permission denied"
    )
    with patch("aegis.execution.docker_sandbox.subprocess.run", return_value=ok_proc):
        assert _cleanup_container("aegis-sb-x") == (True, None)
    with patch("aegis.execution.docker_sandbox.subprocess.run", return_value=missing_proc):
        assert _cleanup_container("aegis-sb-x") == (True, None)
    with patch("aegis.execution.docker_sandbox.subprocess.run", return_value=fail_proc):
        verified, err = _cleanup_container("aegis-sb-x")
        assert verified is False
        assert err is not None and "permission denied" in err


def test_launcher_docker_backend_fails_closed_without_image_or_daemon(tmp_path: Path) -> None:
    cfg_no_img = WorkerConfig(workspace_root=tmp_path, execution_backend="docker")
    with pytest.raises(ExecutionBoundaryError, match="docker_image"):
        SubprocessWorkerLauncher(cfg_no_img).run_authorized(_make_authorized())

    cfg_docker = WorkerConfig(
        workspace_root=tmp_path,
        execution_backend="docker",
        docker_image="aegis-worker:test",
    )
    with (
        patch("aegis.execution.docker_sandbox.docker_available", return_value=False),
        pytest.raises(ExecutionBoundaryError, match="refusing insecure host fallback"),
    ):
        SubprocessWorkerLauncher(cfg_docker).run_authorized(_make_authorized())


def test_launcher_docker_backend_preserves_correlation_and_surfaces_cleanup_failure(
    tmp_path: Path,
) -> None:
    cfg = WorkerConfig(
        workspace_root=tmp_path,
        execution_backend="docker",
        docker_image="aegis-worker:test",
    )
    launcher = SubprocessWorkerLauncher(cfg)

    def fake_ok_run(
        self: DockerSandboxRunner,
        command: list[str],
        *,
        stdin_payload: bytes | str | None = None,
    ) -> DockerExecutionResult:
        assert isinstance(stdin_payload, bytes)
        import json

        sec_len = int.from_bytes(stdin_payload[:4], "big")
        assert sec_len == 32
        req_json = stdin_payload[4 + sec_len :].decode("utf-8")
        req = json.loads(req_json)
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id=req["execution_id"],
            authorization_id=req["authorization_id"],
            action_id=req["action_id"],
            status=WorkerOutcomeStatus.COMPLETED,
            output={"ok": True},
            exit_code=0,
            duration_ms=1.0,
        )
        return DockerExecutionResult(
            container_name="aegis-sb-mock",
            returncode=0,
            stdout=resp.model_dump_json(),
            stderr="",
            timed_out=False,
            cleanup_verified=True,
        )

    with patch.object(DockerSandboxRunner, "run", fake_ok_run):
        res = launcher.run_authorized(_make_authorized(), principal_id="alice", session_id="s1")
    assert res.status == WorkerOutcomeStatus.COMPLETED
    assert res.output == {"ok": True}

    def fake_bad_cleanup(
        self: DockerSandboxRunner,
        command: list[str],
        *,
        stdin_payload: str | None = None,
    ) -> DockerExecutionResult:
        return DockerExecutionResult(
            container_name="aegis-sb-dirty",
            returncode=0,
            stdout="{}",
            stderr="",
            timed_out=False,
            cleanup_verified=False,
            cleanup_error="daemon lost",
        )

    with (
        patch.object(DockerSandboxRunner, "run", fake_bad_cleanup),
        pytest.raises(WorkerCrashError, match="cleanup failed"),
    ):
        launcher.run_authorized(_make_authorized())


def test_docker_runner_oversized_stdout_stderr_and_timeout(tmp_path: Path) -> None:
    """Use a real Python child as a stand-in for docker argv to verify streaming cap & timeout."""
    cfg = DockerSandboxConfig(
        image="aegis-worker:test",
        workspace_dir=tmp_path,
        max_output_bytes=512,
        timeout_seconds=5.0,
    )
    runner = DockerSandboxRunner(cfg)
    spam_cmd = [
        sys.executable,
        "-c",
        "import sys; sys.stdout.write('O'*5000); sys.stderr.write('E'*5000)",
    ]
    with (
        patch("aegis.execution.docker_sandbox.docker_available", return_value=True),
        patch(
            "aegis.execution.docker_sandbox.build_hardened_docker_command",
            return_value=spam_cmd,
        ),
        patch("aegis.execution.docker_sandbox._cleanup_container", return_value=(True, None)),
    ):
        res = runner.run(["ignored"])
    assert res.returncode == 0
    assert len(res.stdout) == 512 and res.stdout_truncated is True
    assert len(res.stderr) == 512 and res.stderr_truncated is True
    assert res.cleanup_verified is True

    sleep_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
    cfg_short = cfg.model_copy(update={"timeout_seconds": 0.4})
    runner_short = DockerSandboxRunner(cfg_short)
    with (
        patch("aegis.execution.docker_sandbox.docker_available", return_value=True),
        patch(
            "aegis.execution.docker_sandbox.build_hardened_docker_command",
            return_value=sleep_cmd,
        ),
        patch("aegis.execution.docker_sandbox._cleanup_container", return_value=(True, None)),
    ):
        res_to = runner_short.run(["ignored"])
    assert res_to.timed_out is True
    assert res_to.returncode == -1


# ---------------------------------------------------------------------------
# 5. Filesystem Race Hardening & Cleanup After Failed Write
# ---------------------------------------------------------------------------


def test_sandbox_write_atomic_cleans_temp_file_on_replace_failure(tmp_path: Path) -> None:
    sb = MockSandbox(tmp_path / "sb")
    with (
        patch("aegis.execution.sandbox.os.replace", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        sb.write_file_atomic("sub/file.txt", "data")
    leftovers = list((sb.root / "sub").glob(".aegis_tmp_*"))
    assert leftovers == []


def test_sandbox_write_atomic_detects_parent_target_swap(tmp_path: Path) -> None:
    """Exercise the Windows non-dir_fd fallback race guard without mutating global os.name."""
    import os
    from types import SimpleNamespace

    sb = MockSandbox(tmp_path / "sb")
    outside = tmp_path / "outside.txt"
    calls = 0
    orig_resolve = sb.resolve_safe_path

    def swapped_resolve(rel: str) -> Path:
        nonlocal calls
        calls += 1
        if calls >= 2:
            return outside
        return orig_resolve(rel)

    # Module-local proxy so pathlib/tempfile continue seeing the real host os.name
    sandbox_os_proxy = SimpleNamespace(
        **{k: getattr(os, k) for k in dir(os) if not k.startswith("__")}
    )
    sandbox_os_proxy.name = "nt"

    real_os_name = os.name
    with (
        patch("aegis.execution.sandbox.os", sandbox_os_proxy),
        patch.object(sb, "resolve_safe_path", side_effect=swapped_resolve),
        pytest.raises(ExecutionBoundaryError, match="race detected"),
    ):
        assert os.name == real_os_name
        sb.write_file_atomic("safe/target.txt", "payload")
    assert not outside.exists()


def test_sandbox_write_atomic_blocks_symlink_parent_and_leaf_posix(tmp_path: Path) -> None:
    """Verify POSIX dir_fd/O_NOFOLLOW path blocks real symlink parent and leaf targets."""
    import os

    if os.name == "nt" or not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        pytest.skip("POSIX dir_fd + O_NOFOLLOW required")

    sb = MockSandbox(tmp_path / "sb")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "escape.txt"
    outside_file.write_text("original", encoding="utf-8")

    # 1. Symlinked parent directory must be blocked via dir_fd + O_DIRECTORY + O_NOFOLLOW
    os.symlink(outside_dir, sb.root / "evil_parent")
    with pytest.raises(ExecutionBoundaryError, match="dir_fd/O_NOFOLLOW"):
        sb.write_file_atomic("evil_parent/escape.txt", "OVERWRITTEN")
    assert outside_file.read_text(encoding="utf-8") == "original"

    # 2. Symlinked destination leaf must be blocked
    real_sub = sb.root / "real_sub"
    real_sub.mkdir()
    os.symlink(outside_file, real_sub / "evil_leaf.txt")
    with pytest.raises(ExecutionBoundaryError, match="Symlink destination"):
        sb.write_file_atomic("real_sub/evil_leaf.txt", "OVERWRITTEN")
    assert outside_file.read_text(encoding="utf-8") == "original"


@pytest.mark.parametrize("bad_path", ["../escape.txt", "a/../../b", "/etc/passwd", "C:/x.txt", ""])
def test_sandbox_write_atomic_rejects_escape_paths(tmp_path: Path, bad_path: str) -> None:
    sb = MockSandbox(tmp_path / "sb")
    with pytest.raises(ExecutionBoundaryError):
        sb.write_file_atomic(bad_path, "nope")
