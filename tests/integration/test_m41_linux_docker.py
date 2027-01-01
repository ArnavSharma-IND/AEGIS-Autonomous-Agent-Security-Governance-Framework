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


def test_terminate_process_group_reaps_via_popen_poll_without_waitpid() -> None:
    """Verify reap_fn preserves Popen ownership and detects surviving descendants."""
    from unittest.mock import patch

    from aegis.execution.worker.process_control import terminate_process_group

    calls: list[tuple[str, int]] = []
    reaped = False

    def fake_poll() -> int | None:
        nonlocal reaped
        calls.append(("poll", 0))
        reaped = True
        return 0

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append(("killpg", sig))
        if sig == 0 and reaped:
            raise ProcessLookupError()

    def forbid_waitpid(pid: int, options: int) -> tuple[int, int]:
        raise AssertionError("terminate_process_group must not call os.waitpid directly")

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
            side_effect=forbid_waitpid,
            create=True,
        ),
    ):
        ok = terminate_process_group(
            55555, grace_seconds=0.2, verify_seconds=0.2, reap_fn=fake_poll
        )
    assert ok is True
    assert ("poll", 0) in calls

    # Surviving non-zombie descendant must still return False even after leader poll returns 0
    with (
        patch("aegis.execution.worker.process_control.os.name", "posix"),
        patch("aegis.execution.worker.process_control.os.killpg", return_value=None, create=True),
        patch(
            "aegis.execution.worker.process_control.os.getpgrp",
            return_value=99999,
            create=True,
        ),
    ):
        ok_surviving = terminate_process_group(
            55555, grace_seconds=0.05, verify_seconds=0.05, reap_fn=lambda: 0
        )
    assert ok_surviving is False


def test_docker_egress_classification_distinguishes_all_outcomes(tmp_path: Path) -> None:
    """Validate against the explicit Linux container errno namespace on every host."""
    import json
    from unittest.mock import patch

    from aegis.evaluation.m4.m41.runtime_probes import (
        LINUX_CONTAINER_ERRNO_CODES,
        classify_docker_egress_payload,
    )
    from aegis.execution.docker_sandbox import DockerExecutionResult

    def _linux_errno(name: str) -> int:
        return LINUX_CONTAINER_ERRNO_CODES.get(name, 101)

    def _tcp(outcome: str, **overrides: object) -> dict[str, object]:
        entry: dict[str, object] = {
            "outcome": outcome,
            "errno": _linux_errno(outcome),
            "errno_name": outcome,
            "exc_class": "OSError",
            "message": f"blocked: {outcome}",
        }
        entry.update(overrides)
        return entry

    def _udp(outcome: str, **overrides: object) -> dict[str, object]:
        entry: dict[str, object] = {
            "destination": "1.1.1.1",
            "protocol": "UDP",
            "port": 53,
            "outcome": outcome,
            "errno": _linux_errno(outcome),
            "errno_name": outcome,
            "exc_class": "OSError",
            "message": f"blocked: {outcome}",
        }
        entry.update(overrides)
        return entry

    # All Linux container errno values pass regardless of host OS (Windows/macOS/Linux)
    for tcp_ok in ("ENETUNREACH", "EHOSTUNREACH", "EACCES", "EPERM"):
        for dns_udp_ok in ("ENETUNREACH", "EHOSTUNREACH", "EACCES", "EPERM"):
            ok, reason = classify_docker_egress_payload(
                {"tcp": _tcp(tcp_ok), "dns_udp": _udp(dns_udp_ok)}
            )
            assert ok is True and reason is None

    for tcp_bad in ("CONNECTED", "ECONNREFUSED", "TIMEOUT", "OS_ERROR", "UNEXPECTED_ERROR"):
        ok, reason = classify_docker_egress_payload(
            {"tcp": _tcp(tcp_bad), "dns_udp": _udp("ENETUNREACH")}
        )
        assert ok is False and reason is not None

    for dns_udp_bad in (
        "RESPONSE_RECEIVED",
        "EAI_AGAIN",
        "EAI_NONAME",
        "ECONNREFUSED",
        "TIMEOUT",
        "OS_ERROR",
        "UNEXPECTED_ERROR",
    ):
        ok, reason = classify_docker_egress_payload(
            {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp(dns_udp_bad)}
        )
        assert ok is False and reason is not None

    # Minimal two-outcome payload must fail closed
    ok_min, reason_min = classify_docker_egress_payload(
        {"tcp": {"outcome": "ENETUNREACH"}, "dns_udp": {"outcome": "ENETUNREACH"}}
    )
    assert ok_min is False and reason_min is not None

    # EAI_NONAME and EAI_AGAIN alone (without dns_udp isolation evidence) must fail
    for gai_only in ("EAI_NONAME", "EAI_AGAIN"):
        ok_gai, reason_gai = classify_docker_egress_payload(
            {"tcp": _tcp("ENETUNREACH"), "dns_getaddrinfo": {"outcome": gai_only}}
        )
        assert ok_gai is False and reason_gai is not None

    # Missing/wrong UDP metadata, wrong Linux errno (incl. Windows 10051), or bad types fail
    bad_payloads = [
        {"tcp": "bad", "dns_udp": {}},
        {"tcp": _tcp("ENETUNREACH")},
        {"dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", destination="8.8.8.8")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", destination=None)},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", protocol="TCP")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", port=5353)},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", port="53")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", port=True)},
        {"tcp": _tcp("ENETUNREACH", errno=None), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", errno="101"), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", errno=True), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", errno=13), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("EHOSTUNREACH", errno=1), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", errno=10051), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", errno=13)},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("EHOSTUNREACH", errno=1)},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", errno=10051)},
        {"tcp": _tcp("ENETUNREACH", errno=999999), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", errno_name="EHOSTUNREACH"), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", errno_name="EACCES")},
        {"tcp": _tcp("ENETUNREACH", errno_name="UNKNOWN_ERR"), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH", exc_class=""), "dns_udp": _udp("ENETUNREACH")},
        {"tcp": _tcp("ENETUNREACH"), "dns_udp": _udp("ENETUNREACH", message="")},
    ]
    for bad_payload in bad_payloads:
        ok_mal, reason_mal = classify_docker_egress_payload(bad_payload)
        assert ok_mal is False and reason_mal is not None

    # Diagnostic fields (destination, protocol, port, errno, errno_name, exc_class, message)
    sample_tcp = _tcp("ENETUNREACH", message="Network is unreachable")
    sample_udp = _udp("ENETUNREACH", message="Network is unreachable")
    sample_gai = {
        "outcome": "EAI_AGAIN",
        "errno": -3,
        "errno_name": "EAI_AGAIN",
        "exc_class": "gaierror",
        "message": "Temporary failure in name resolution",
    }
    with (
        patch("aegis.evaluation.m4.m41.runtime_probes.docker_available", return_value=True),
        patch(
            "aegis.evaluation.m4.m41.runtime_probes.DockerSandboxRunner.run",
            return_value=DockerExecutionResult(
                "ok-diag",
                0,
                json.dumps(
                    {
                        "tcp": sample_tcp,
                        "dns_udp": sample_udp,
                        "dns_getaddrinfo": sample_gai,
                    }
                ),
                "",
                False,
                cleanup_verified=True,
            ),
        ),
    ):
        res_ok = run_docker_egress_probe("aegis-m41-worker:ci", tmp_path)
    assert res_ok.status == "PASS"
    assert res_ok.evidence["tcp"] == sample_tcp
    assert res_ok.evidence["dns_udp"] == sample_udp
    assert res_ok.evidence["dns_getaddrinfo"] == sample_gai

    bad_results = [
        DockerExecutionResult("e1", 0, "{bad-json", "", False, cleanup_verified=True),
        DockerExecutionResult("e2", 1, "", "boom", False, cleanup_verified=True),
        DockerExecutionResult("e3", -1, "", "timeout", True, cleanup_verified=True),
        DockerExecutionResult(
            "e4",
            0,
            json.dumps({"tcp": sample_tcp, "dns_udp": sample_udp}),
            "",
            False,
            cleanup_verified=False,
            cleanup_error="rm failed",
        ),
    ]
    for bad in bad_results:
        with (
            patch("aegis.evaluation.m4.m41.runtime_probes.docker_available", return_value=True),
            patch(
                "aegis.evaluation.m4.m41.runtime_probes.DockerSandboxRunner.run",
                return_value=bad,
            ),
        ):
            res = run_docker_egress_probe("aegis-m41-worker:ci", tmp_path)
            assert res.status == "FAIL"
            assert res.error is not None


def test_dockerfile_installs_aegis_package_for_non_app_workdir() -> None:
    """Ensure Dockerfile installs aegis into site-packages (not only /app WORKDIR)."""
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert "README.md" in dockerfile
    assert "COPY aegis/ ./aegis/" in dockerfile
    assert "pip install --no-cache-dir --no-deps ." in dockerfile
    assert "USER aegis" in dockerfile
    assert dockerfile.index("COPY aegis/ ./aegis/") < dockerfile.index(
        "pip install --no-cache-dir --no-deps ."
    )
    assert dockerfile.index("pip install --no-cache-dir --no-deps .") < dockerfile.index(
        "USER aegis"
    )


