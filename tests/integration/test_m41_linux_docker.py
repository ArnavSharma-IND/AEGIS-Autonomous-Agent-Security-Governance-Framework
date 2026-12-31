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
