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
- Bounded streaming stdout/stderr capture (real memory bound at ``max_output_bytes``)
- Explicit, verified ``docker rm -f`` cleanup on every outcome (never silently ignored)
- Fail-closed when Docker binary or daemon is unavailable (no insecure host fallback)
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import IO
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.exceptions import ExecutionBoundaryError

_LOGGER = logging.getLogger(__name__)
_READ_CHUNK_BYTES = 8192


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
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    cleanup_verified: bool = True
    cleanup_error: str | None = None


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
    mount_spec = f"type=bind,src={ws},dst=/workspace"
    if not config.writable_workspace:
        mount_spec += ",readonly"
    return [
        "docker",
        "run",
        "--name",
        container_name,
        "--rm",
        "-i",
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
        mount_spec,
        "--workdir",
        "/workspace",
        config.image,
        *command,
    ]


class _BoundedStreamReader:
    """Reads a subprocess byte stream with a hard in-memory cap while draining pipes."""

    def __init__(self, stream: IO[bytes] | None, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._buf = bytearray()
        self.truncated = False
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        if self._stream is not None:
            self._thread.start()

    def _run(self) -> None:
        assert self._stream is not None
        try:
            while True:
                chunk = self._stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                remaining = self._max_bytes - len(self._buf)
                if remaining > 0:
                    self._buf.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        self.truncated = True
                else:
                    self.truncated = True
        finally:
            self._stream.close()

    def join_text(self, timeout: float = 2.0) -> str:
        if self._thread.is_alive():
            self._thread.join(timeout=timeout)
        return self._buf.decode("utf-8", errors="replace")


def _cleanup_container(container_name: str) -> tuple[bool, str | None]:
    """Force-remove a container and report explicit verification status."""
    try:
        proc = subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            timeout=5.0,
            text=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"docker rm -f {container_name} failed: {exc}"
        _LOGGER.warning(msg)
        return False, msg

    if proc.returncode == 0:
        return True, None
    err_text = (proc.stderr or "").strip()
    lower = err_text.lower()
    # --rm may have already removed the container cleanly
    if "no such container" in lower:
        return True, None
    msg = f"docker rm -f {container_name} exited {proc.returncode}: {err_text}"
    _LOGGER.warning(msg)
    return False, msg


class DockerSandboxRunner:
    """Executes bounded commands inside a hardened Docker container (fail-closed)."""

    def __init__(self, config: DockerSandboxConfig) -> None:
        self._config = config

    def run(
        self,
        command: list[str],
        *,
        stdin_payload: bytes | str | None = None,
    ) -> DockerExecutionResult:
        if not docker_available():
            raise ExecutionBoundaryError(
                "Docker daemon is unavailable; refusing insecure host fallback (fail-closed)"
            )
        cname = f"aegis-sb-{uuid4().hex[:12]}"
        argv = build_hardened_docker_command(self._config, command, container_name=cname)
        timed_out = False
        returncode = -1
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out_reader = _BoundedStreamReader(proc.stdout, self._config.max_output_bytes)
        err_reader = _BoundedStreamReader(proc.stderr, self._config.max_output_bytes)
        out_reader.start()
        err_reader.start()

        try:
            if stdin_payload is not None and proc.stdin is not None:
                raw_bytes = (
                    stdin_payload
                    if isinstance(stdin_payload, bytes)
                    else stdin_payload.encode("utf-8")
                )
                try:
                    proc.stdin.write(raw_bytes)
                    proc.stdin.flush()
                except BrokenPipeError:
                    pass
                finally:
                    proc.stdin.close()
            try:
                returncode = proc.wait(timeout=self._config.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                proc.wait(timeout=2.0)
                returncode = -1
        finally:
            cleanup_ok, cleanup_err = _cleanup_container(cname)

        stdout = out_reader.join_text()
        stderr = err_reader.join_text()
        return DockerExecutionResult(
            container_name=cname,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            stdout_truncated=out_reader.truncated,
            stderr_truncated=err_reader.truncated,
            cleanup_verified=cleanup_ok,
            cleanup_error=cleanup_err,
        )
