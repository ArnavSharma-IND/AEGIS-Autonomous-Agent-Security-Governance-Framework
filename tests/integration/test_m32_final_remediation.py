"""Targeted tests for M3.2 final remediation: Docker secret handoff & POSIX kill verification."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

from aegis.core.action import AuthorizedAction
from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.execution.worker.process_control import terminate_process_group
from aegis.execution.worker.worker_config import WorkerConfig
from aegis.execution.worker.worker_launcher import SubprocessWorkerLauncher
from aegis.execution.worker.worker_protocol import (
    WORKER_PROTOCOL_VERSION,
    WorkerExecutionRequest,
    sign_worker_request,
)
from aegis.execution.worker.worker_result import WorkerExecutionResponse, WorkerOutcomeStatus


def _make_authorized(rel_path: str = "secret_note.txt") -> AuthorizedAction:
    return AuthorizedAction(
        authorization_id="auth-final-1",
        action_id="act-final-1",
        trace_id="trace-final-1",
        action_hash="c" * 64,
        decision=EnforcementDecisionType.ALLOW,
        policy_id="pol-final",
        reason="m32 final remediation test",
        approved_tool_name="fs_read_file",
        approved_operation=OperationType.READ,
        approved_resource=rel_path,
        approved_arguments={"path": rel_path},
    )


def _frame(secret: bytes, payload: str) -> bytes:
    return len(secret).to_bytes(4, byteorder="big", signed=False) + secret + payload.encode("utf-8")


# ---------------------------------------------------------------------------
# 1. Real End-to-End Docker Backend Secret-Frame Authentication
# ---------------------------------------------------------------------------


def test_docker_backend_real_worker_auth_and_no_secret_in_argv(tmp_path: Path) -> None:
    """Runs the real subprocess_worker via --secret-stdin-frame through SubprocessWorkerLauncher."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "secret_note.txt").write_text("authenticated-via-stdin-frame", encoding="utf-8")

    cfg = WorkerConfig(
        workspace_root=ws,
        execution_backend="docker",
        docker_image="aegis-worker:test",
        timeout_seconds=5.0,
    )
    launcher = SubprocessWorkerLauncher(cfg)
    captured_argv: list[str] = []

    def standin_docker_argv(
        docker_cfg: object,
        command: list[str],
        *,
        container_name: str,
    ) -> list[str]:
        # Replace container's 'python3' with current host Python running the real worker
        argv = [sys.executable, *command[1:]]
        captured_argv.extend(argv)
        return argv

    with (
        patch("aegis.execution.docker_sandbox.docker_available", return_value=True),
        patch(
            "aegis.execution.docker_sandbox.build_hardened_docker_command",
            side_effect=standin_docker_argv,
        ),
        patch("aegis.execution.docker_sandbox._cleanup_container", return_value=(True, None)),
    ):
        resp = launcher.run_authorized(
            _make_authorized("secret_note.txt"),
            principal_id="alice",
            session_id="sess-final",
        )

    assert "--secret-stdin-frame" in captured_argv
    assert resp.status == WorkerOutcomeStatus.COMPLETED
    assert "authenticated-via-stdin-frame" in str(resp.output)


def _run_worker_stdin(launch_id: str, raw_stdin: bytes) -> WorkerExecutionResponse:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "aegis.execution.worker.subprocess_worker",
            "--launch-id",
            launch_id,
            "--secret-stdin-frame",
        ],
        input=raw_stdin,
        capture_output=True,
        timeout=5.0,
        check=False,
    )
    return WorkerExecutionResponse.model_validate_json(proc.stdout.decode("utf-8"))


def _signed_request(workspace: Path, secret: bytes, launch_id: str) -> WorkerExecutionRequest:
    now = time.time()
    unsigned = WorkerExecutionRequest(
        protocol_version=WORKER_PROTOCOL_VERSION,
        launch_id=launch_id,
        execution_id="exec-f1",
        authorization_id="auth-f1",
        action_id="act-f1",
        trace_id="trace-f1",
        action_hash="d" * 64,
        decision=EnforcementDecisionType.ALLOW,
        tool_name="fs_read_file",
        operation=OperationType.READ,
        resource="a.txt",
        arguments={"path": "a.txt"},
        principal_id="alice",
        session_id="sess-f1",
        workspace_root=str(workspace),
        request_nonce="nonce-final-1",
        issued_at_epoch=now,
        expires_at_epoch=now + 30.0,
    )
    return sign_worker_request(unsigned, secret)


def test_worker_stdin_frame_rejects_missing_wrong_and_tampered_secret(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hi", encoding="utf-8")
    good_secret = os.urandom(32)
    wrong_secret = os.urandom(32)
    req = _signed_request(tmp_path, good_secret, "launch-neg-1")

    # Missing frame
    r_missing = _run_worker_stdin("launch-neg-1", b"")
    assert r_missing.status == WorkerOutcomeStatus.DENIED
    assert "secret" in (r_missing.error or "").lower()

    # Invalid frame length
    r_badlen = _run_worker_stdin("launch-neg-1", (4).to_bytes(4, "big") + b"1234" + b"{}")
    assert r_badlen.status == WorkerOutcomeStatus.DENIED
    assert "invalid stdin secret frame length" in (r_badlen.error or "").lower()

    # Wrong secret
    r_wrong = _run_worker_stdin("launch-neg-1", _frame(wrong_secret, req.model_dump_json()))
    assert r_wrong.status == WorkerOutcomeStatus.DENIED

    # Tampered signature with right secret
    tampered = req.model_copy(update={"hmac_sha256": "0" * 64})
    r_tampered = _run_worker_stdin("launch-neg-1", _frame(good_secret, tampered.model_dump_json()))
    assert r_tampered.status == WorkerOutcomeStatus.DENIED

    # Sanity check: valid frame succeeds
    r_ok = _run_worker_stdin("launch-neg-1", _frame(good_secret, req.model_dump_json()))
    assert r_ok.status == WorkerOutcomeStatus.COMPLETED


# ---------------------------------------------------------------------------
# 2. POSIX Post-SIGKILL Cleanup Verification
# ---------------------------------------------------------------------------


def test_posix_cleanup_child_exits_after_sigterm_without_sigkill() -> None:
    calls: list[tuple[int, int]] = []
    sigkill = getattr(signal, "SIGKILL", 9)

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append((pgid, sig))
        if sig == 0:
            raise ProcessLookupError

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.killpg", fake_killpg, create=True),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 99999, create=True),
        patch("aegis.execution.worker.process_control.signal.SIGKILL", sigkill, create=True),
    ):
        assert terminate_process_group(22222, grace_seconds=0.1, verify_seconds=0.1) is True

    assert (22222, signal.SIGTERM) in calls
    assert (22222, sigkill) not in calls


def test_posix_cleanup_verifies_disappearance_after_sigkill() -> None:
    sigkill = getattr(signal, "SIGKILL", 9)
    state = {"killed": False, "checks": 0}

    def fake_killpg(pgid: int, sig: int) -> None:
        if sig == sigkill:
            state["killed"] = True
            return
        if sig == 0:
            state["checks"] += 1
            if state["killed"] and state["checks"] >= 2:
                raise ProcessLookupError

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.killpg", fake_killpg, create=True),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 99999, create=True),
        patch("aegis.execution.worker.process_control.signal.SIGKILL", sigkill, create=True),
    ):
        assert terminate_process_group(33333, grace_seconds=0.05, verify_seconds=0.2) is True
    assert state["killed"] is True


def test_posix_cleanup_returns_false_on_verify_timeout_and_permission_error() -> None:
    sigkill = getattr(signal, "SIGKILL", 9)

    def never_dies(pgid: int, sig: int) -> None:
        return None

    def perm_on_verify(pgid: int, sig: int) -> None:
        if sig == sigkill:
            return None
        if sig == 0:
            raise PermissionError

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.getpgrp", lambda: 99999, create=True),
        patch("aegis.execution.worker.process_control.signal.SIGKILL", sigkill, create=True),
    ):
        with patch("aegis.execution.worker.process_control.os.killpg", never_dies, create=True):
            assert terminate_process_group(44444, grace_seconds=0.05, verify_seconds=0.05) is False
        with patch("aegis.execution.worker.process_control.os.killpg", perm_on_verify, create=True):
            assert terminate_process_group(44444, grace_seconds=0.05, verify_seconds=0.05) is False
