"""Configuration for isolated SubprocessToolWorker."""

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class WorkerConfig(BaseModel):
    """Strict configuration controlling worker OS isolation, env allowlist, and resource bounds."""

    model_config = ConfigDict(frozen=True)

    workspace_root: Path
    allowed_env_vars: tuple[str, ...] = (
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "PYTHONIOENCODING",
    )
    allowed_http_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")
    allowed_http_ports: tuple[int, ...] = ()
    timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    max_cpu_seconds: int | None = Field(default=None, ge=1, le=300)
    max_memory_bytes: int | None = Field(default=None, ge=1_048_576)
    max_file_bytes: int | None = Field(default=None, ge=1024)
    max_open_fds: int | None = Field(default=None, ge=16)
    max_pids: int | None = Field(default=None, ge=1)
    tmp_dir: Path | None = None
    execution_backend: Literal["subprocess", "docker"] = "subprocess"
    docker_image: str | None = None
    max_request_bytes: int = Field(default=65536, ge=256)
    max_response_bytes: int = Field(default=131072, ge=256)
    max_stderr_bytes: int = Field(default=16384, ge=128)
    max_write_bytes: int = Field(default=65536, ge=64)
