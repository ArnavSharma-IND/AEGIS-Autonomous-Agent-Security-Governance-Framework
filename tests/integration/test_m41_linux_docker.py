"""M4.1 real-runtime Linux and Docker security verification tests.

When ``AEGIS_REQUIRE_LINUX_DOCKER=1`` (set in GitHub Actions Ubuntu CI), any
missing Linux/Docker runtime FAILS instead of skipping — enforcing zero skips
for applicable security tests.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis.evaluation.m4.m41.runtime_probes import (
    capture_environment_metadata,
    run_docker_egress_probe,
    run_docker_worker_auth_probe,
    run_posix_descendant_cleanup_probe,
    run_posix_filesystem_race_probe,
)
from aegis.execution.docker_sandbox import docker_available

_REQUIRE_REAL = os.environ.get("AEGIS_REQUIRE_LINUX_DOCKER") == "1"
_DOCKER_IMAGE = os.environ.get("AEGIS_M41_DOCKER_IMAGE", "aegis-m41-worker:ci")


def test_environment_metadata_capture_returns_required_fields() -> None:
    meta = capture_environment_metadata()
    for key in (
        "timestamp_utc",
        "git_head",
        "os_name",
        "platform",
        "kernel_release",
        "python_version",
        "docker_daemon_available",
    ):
        assert key in meta


def test_m41_posix_descendant_cleanup(tmp_path: Path) -> None:
    if os.name == "nt":
        if _REQUIRE_REAL:
            pytest.fail("AEGIS_REQUIRE_LINUX_DOCKER=1 requires Linux POSIX runtime")
        res = run_posix_descendant_cleanup_probe(tmp_path)
        assert res.status == "UNSUPPORTED_ENVIRONMENT"
        return
    res = run_posix_descendant_cleanup_probe(tmp_path)
    assert res.status == "PASS", f"{res.error}: {res.evidence}"


def test_m41_posix_filesystem_race(tmp_path: Path) -> None:
    if os.name == "nt":
        if _REQUIRE_REAL:
            pytest.fail("AEGIS_REQUIRE_LINUX_DOCKER=1 requires Linux POSIX runtime")
        res = run_posix_filesystem_race_probe(tmp_path)
        assert res.status == "UNSUPPORTED_ENVIRONMENT"
        return
    res = run_posix_filesystem_race_probe(tmp_path)
    assert res.status == "PASS", f"{res.error}: {res.evidence}"


def test_m41_docker_network_egress_blocked(tmp_path: Path) -> None:
    if not docker_available():
        if _REQUIRE_REAL:
            pytest.fail("AEGIS_REQUIRE_LINUX_DOCKER=1 requires live Docker daemon")
        res = run_docker_egress_probe(_DOCKER_IMAGE, tmp_path)
        assert res.status == "UNSUPPORTED_ENVIRONMENT"
        return
    res = run_docker_egress_probe(_DOCKER_IMAGE, tmp_path)
    assert res.status == "PASS", f"{res.error}: {res.evidence}"


def test_m41_docker_worker_stdin_frame_auth(tmp_path: Path) -> None:
    if not docker_available():
        if _REQUIRE_REAL:
            pytest.fail("AEGIS_REQUIRE_LINUX_DOCKER=1 requires live Docker daemon")
        res = run_docker_worker_auth_probe(_DOCKER_IMAGE, tmp_path)
        assert res.status == "UNSUPPORTED_ENVIRONMENT"
        return
    res = run_docker_worker_auth_probe(_DOCKER_IMAGE, tmp_path)
    assert res.status == "PASS", f"{res.error}: {res.evidence}"


def test_m41_docker_worker_auth_probe_fails_closed_on_bad_outputs(tmp_path: Path) -> None:
    from unittest.mock import patch

    from aegis.execution.docker_sandbox import DockerExecutionResult

    cases = [
        DockerExecutionResult("c1", 0, "", "empty err", False, cleanup_verified=True),
        DockerExecutionResult("c2", 0, "{not-json", "bad json", False, cleanup_verified=True),
        DockerExecutionResult("c3", -1, "", "timed out", True, cleanup_verified=True),
        DockerExecutionResult(
            "c4", 0, "{}", "cleanup err", False, cleanup_verified=False, cleanup_error="rm failed"
        ),
    ]
    for bad_res in cases:
        with (
            patch("aegis.evaluation.m4.m41.runtime_probes.docker_available", return_value=True),
            patch(
                "aegis.evaluation.m4.m41.runtime_probes.DockerSandboxRunner.run",
                return_value=bad_res,
            ),
        ):
            out = run_docker_worker_auth_probe("aegis-m41-worker:ci", tmp_path)
            assert out.status == "FAIL"
            assert out.error is not None


def test_concurrent_dir_swap_race_detects_vulnerable_and_passes_hardened(tmp_path: Path) -> None:
    """Verify the concurrent race harness catches a leaking reader and passes a blocking one."""
    from aegis.core.exceptions import ExecutionBoundaryError
    from aegis.evaluation.m4.m41.runtime_probes import run_concurrent_dir_swap_race

    sb_vuln = tmp_path / "sb_vuln"
    sb_hard = tmp_path / "sb_hard"
    alt = tmp_path / "alt"
    sb_vuln.mkdir()
    sb_hard.mkdir()
    alt.mkdir()
    (alt / "target.txt").write_text("OUTSIDE_RACE", encoding="utf-8")

    # Simulate directory swap with copytree (avoids Windows WinError 1314 symlink privilege
    # and keeps alt intact across repeated race iterations).
    import shutil

    def fake_swap(src: Path, dst: Path) -> None:
        shutil.copytree(src, dst)

    def vuln_reader(rel: str) -> str:
        return (sb_vuln / rel).read_text(encoding="utf-8")

    def hardened_reader(rel: str) -> str:
        raise ExecutionBoundaryError("blocked symlink")

    res_vuln = run_concurrent_dir_swap_race(
        vuln_reader, sb_vuln, alt, iterations=40, symlink_fn=fake_swap
    )
    assert res_vuln["overlapping_attempts"] >= 1
    assert res_vuln["symlink_activations"] >= 1
    assert res_vuln["outside_secret_leaked"] is True

    res_hard = run_concurrent_dir_swap_race(
        hardened_reader, sb_hard, alt, iterations=40, symlink_fn=fake_swap
    )
    assert res_hard["overlapping_attempts"] >= 1
    assert res_hard["symlink_activations"] >= 1
    assert res_hard["outside_secret_leaked"] is False
    assert res_hard["blocked_reads"] >= 1


def test_docker_egress_probe_code_is_valid_python() -> None:
    """Catch SyntaxError in the container egress probe source on every OS."""
    from aegis.evaluation.m4.m41.runtime_probes import DOCKER_EGRESS_PROBE_CODE

    compiled = compile(DOCKER_EGRESS_PROBE_CODE, "<docker_egress_probe>", "exec")
    assert compiled is not None


def test_docker_mount_syntax_omits_invalid_rw_and_uses_readonly(tmp_path: Path) -> None:
    """Ensure Docker --mount syntax never emits invalid standalone ',rw' option."""
    from aegis.execution.docker_sandbox import DockerSandboxConfig, build_hardened_docker_command

    cfg_rw = DockerSandboxConfig(
        image="aegis-test:ci", workspace_dir=tmp_path, writable_workspace=True
    )
    cmd_rw = build_hardened_docker_command(cfg_rw, ["python", "-V"], container_name="c-rw")
    mount_rw = cmd_rw[cmd_rw.index("--mount") + 1]
    assert ",rw" not in mount_rw
    assert "readonly" not in mount_rw
    assert "type=bind,src=" in mount_rw and ",dst=/workspace" in mount_rw

    cfg_ro = DockerSandboxConfig(
        image="aegis-test:ci", workspace_dir=tmp_path, writable_workspace=False
    )
    cmd_ro = build_hardened_docker_command(cfg_ro, ["python", "-V"], container_name="c-ro")
    mount_ro = cmd_ro[cmd_ro.index("--mount") + 1]
    assert mount_ro.endswith(",dst=/workspace,readonly")


def test_terminate_process_group_reaps_leader_before_polling() -> None:
    """Verify reap_pid invokes non-blocking waitpid so zombie leaders don't stall PGID cleanup."""
    from unittest.mock import patch

    from aegis.execution.worker.process_control import terminate_process_group

    calls: list[tuple[str, int]] = []
    reaped = False

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append(("killpg", sig))
        if sig == 0 and reaped:
            raise ProcessLookupError()

    def fake_waitpid(pid: int, options: int) -> tuple[int, int]:
        nonlocal reaped
        calls.append(("waitpid", pid))
        reaped = True
        return (pid, 0)

    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch(
            "aegis.execution.worker.process_control.os.killpg",
            side_effect=fake_killpg,
            create=True,
        ),
        patch(
            "aegis.execution.worker.process_control.os.getpgrp",
            return_value=99999,
            create=True,
        ),
        patch(
            "aegis.execution.worker.process_control.os.waitpid",
            side_effect=fake_waitpid,
            create=True,
        ),
        patch("aegis.execution.worker.process_control.os.WNOHANG", 1, create=True),
    ):
        ok = terminate_process_group(55555, grace_seconds=0.2, verify_seconds=0.2, reap_pid=55555)
    assert ok is True
    assert ("waitpid", 55555) in calls


