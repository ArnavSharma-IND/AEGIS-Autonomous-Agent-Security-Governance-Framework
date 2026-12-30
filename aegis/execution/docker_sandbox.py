"""Hardened Docker container execution runner for AEGIS M3.2d.

Enforces:
- ``--network none``
- ``--read-only``
- ``--cap-drop ALL``
- ``--security-opt no-new-privileges``
- Non-root ``--user``
- Explicit ``--cpus``, ``--memory``, and ``--pids-limit``
- Controlled ``--tmpfs /tmp:rw,noexec,nosuid,nodev,size=...``
- Minimal workspace bind mount (no Docker socket or sensitive host mounts)
- Guaranteed ``docker rm -f`` cleanup on every outcome
- Fail-closed when Docker binary or daemon is unavailable (no insecure host fallback)
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.exceptions import ExecutionBoundaryError


class DockerSandboxConfig(BaseModel):
    """Strict isolation configuration for hardened Docker container execution."""

    model_config = ConfigDict(frozen=True)

    image: str
    workspace_dir: Path
    user: str = "65534:65534"
    cpus: float = Field(default=1.0, gt=0.0, le=16.0)
    memory: str = "256m"
    pids_limit: int = Field(default=64, ge=8, le=4096)
    tmpfs_size: str = "64m"
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    max_output_bytes: int = Field(default=131072, ge=256)
    writable_workspace: bool = True


@dataclass(frozen=True, slots=True)
class DockerExecutionResult:
    container_name: str
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool


def docker_available() -> bool:
    """Return True only if Docker CLI exists and daemon responds to ``docker info``."""
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def build_hardened_docker_command(
    config: DockerSandboxConfig,
    command: list[str],
    *,
    container_name: str,
) -> list[str]:
    """Build explicit ``docker run`` argv list without shell interpolation."""
    if not command or not all(isinstance(c, str) and c for c in command):
        raise ExecutionBoundaryError("Docker command must be a non-empty list of strings")
    ws = config.workspace_dir.resolve()
    mode = "rw" if config.writable_workspace else "ro"
    return [
        "docker",
        "run",
        "--name",
        container_name,
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        config.user,
        "--cpus",
        str(config.cpus),
        "--memory",
        config.memory,
        "--pids-limit",
        str(config.pids_limit),
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,nodev,size={config.tmpfs_size}",
        "--mount",
        f"type=bind,src={ws},dst=/workspace,{mode}",
        "--workdir",
        "/workspace",
        config.image,
        *command,
    ]


class DockerSandboxRunner:
    """Executes bounded commands inside a hardened Docker container (fail-closed)."""

    def __init__(self, config: DockerSandboxConfig) -> None:
        self._config = config

    def run(self, command: list[str]) -> DockerExecutionResult:
        if not docker_available():
            raise ExecutionBoundaryError(
                "Docker daemon is unavailable; refusing insecure host fallback (fail-closed)"
            )
        cname = f"aegis-sb-{uuid4().hex[:12]}"
        argv = build_hardened_docker_command(self._config, command, container_name=cname)
        timed_out = False
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                timeout=self._config.timeout_seconds,
                text=True,
                check=False,
            )
            stdout = (proc.stdout or "")[: self._config.max_output_bytes]
            stderr = (proc.stderr or "")[: self._config.max_output_bytes]
            return DockerExecutionResult(
                container_name=cname,
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            out_raw = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            err_raw = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            return DockerExecutionResult(
                container_name=cname,
                returncode=-1,
                stdout=out_raw[: self._config.max_output_bytes],
                stderr=err_raw[: self._config.max_output_bytes],
                timed_out=timed_out,
            )
        finally:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    ["docker", "rm", "-f", cname],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                    check=False,
                )
