"""Structured response schema for SubprocessToolWorker."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

from aegis.execution.worker.worker_protocol import WORKER_PROTOCOL_VERSION


class WorkerOutcomeStatus(StrEnum):
    COMPLETED = "COMPLETED"
    DENIED = "DENIED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CRASHED = "CRASHED"


class WorkerExecutionResponse(BaseModel):
    """Strict schema returned by the worker subprocess and launcher."""

    model_config = ConfigDict(frozen=True)

    protocol_version: str = WORKER_PROTOCOL_VERSION
    execution_id: str
    authorization_id: str
    action_id: str
    status: WorkerOutcomeStatus
    output: Any = None
    error: str | None = None
    exit_code: int = 0
    stderr_excerpt: str = ""
    duration_ms: float = 0.0
