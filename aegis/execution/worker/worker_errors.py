"""Exceptions for isolated subprocess tool worker execution."""

from aegis.core.exceptions import ExecutionBoundaryError


class WorkerError(ExecutionBoundaryError):
    """Base error for subprocess worker failures."""


class WorkerAuthorizationError(WorkerError):
    """Raised when an un-authorized or invalid request is passed to the worker."""


class WorkerProtocolError(WorkerError):
    """Raised when worker request/response serialization or schema validation fails."""


class WorkerTimeoutError(WorkerError):
    """Raised when a worker subprocess exceeds its configured wall-clock timeout."""


class WorkerCrashError(WorkerError):
    """Raised when a worker subprocess terminates abnormally with non-zero exit code."""
