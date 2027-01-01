"""Application-level offline execution guard for AEGIS.

Enforces outbound socket blocking within the current Python process when
``AEGIS_OFFLINE_ONLY=1`` or ``DRAWERRR_NO_NETWORK=1`` is active.

IMPORTANT LIMITATION:
    This guard operates strictly at the Python application layer by wrapping
    ``socket.socket.connect`` and ``socket.create_connection``. It is NOT an
    OS-level, kernel-level, or container-level network isolation boundary
    (e.g., Linux ``unshare --net`` or Docker ``--network none``).
"""

from __future__ import annotations

import os
import socket
import threading
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import _socket

from aegis.core.exceptions import ExecutionBoundaryError

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


class OfflineExecutionViolationError(ExecutionBoundaryError):
    """Raised when code attempts outbound network access under offline enforcement."""


def is_offline_mode() -> bool:
    """Return True when offline posture is signaled via environment variables."""
    return (
        os.getenv("AEGIS_OFFLINE_ONLY", "0").strip() == "1"
        or os.getenv("DRAWERRR_NO_NETWORK", "0").strip() == "1"
    )


def _is_loopback_address(address: Any) -> bool:
    if isinstance(address, tuple) and address:
        host = str(address[0]).strip().lower()
        return host in _LOOPBACK_HOSTS
    if isinstance(address, str):
        return address.strip().lower() in _LOOPBACK_HOSTS
    return False


class OfflineExecutionGuard:
    """Context manager blocking Python-level outbound socket connections in offline mode.

    Use ``allow_loopback=True`` only for controlled CPU-local model servers
    (e.g., ``127.0.0.1`` llama-server). Benchmark adapters should keep
    ``allow_loopback=False``.
    """

    _lock = threading.Lock()
    _depth = 0
    _orig_connect: Any = None
    _orig_create_connection: Any = None

    isolation_scope: str = "python_application_socket_layer_only"

    def __init__(self, *, force: bool = False, allow_loopback: bool = False) -> None:
        self._active = force or is_offline_mode()
        self._allow_loopback = allow_loopback
        self._entered = False

    @property
    def active(self) -> bool:
        return self._active

    def __enter__(self) -> "OfflineExecutionGuard":
        if not self._active:
            return self

        allow_loopback = self._allow_loopback

        def _guarded_connect(sock_self: _socket.socket, address: object) -> None:
            if allow_loopback and _is_loopback_address(address):
                OfflineExecutionGuard._orig_connect(sock_self, address)
                return
            raise OfflineExecutionViolationError(
                f"Outbound network connection to {address!r} blocked by OfflineExecutionGuard "
                f"(scope={OfflineExecutionGuard.isolation_scope})"
            )

        def _guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
            if allow_loopback and _is_loopback_address(address):
                return OfflineExecutionGuard._orig_create_connection(address, *args, **kwargs)
            raise OfflineExecutionViolationError(
                f"Outbound network connection to {address!r} blocked by OfflineExecutionGuard "
                f"(scope={OfflineExecutionGuard.isolation_scope})"
            )

        with OfflineExecutionGuard._lock:
            if OfflineExecutionGuard._depth == 0:
                OfflineExecutionGuard._orig_connect = socket.socket.connect
                OfflineExecutionGuard._orig_create_connection = socket.create_connection
                socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
                socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
            OfflineExecutionGuard._depth += 1
            self._entered = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._entered:
            return
        with OfflineExecutionGuard._lock:
            OfflineExecutionGuard._depth -= 1
            if OfflineExecutionGuard._depth == 0:
                socket.socket.connect = OfflineExecutionGuard._orig_connect  # type: ignore[method-assign]
                socket.create_connection = OfflineExecutionGuard._orig_create_connection  # type: ignore[assignment]
                OfflineExecutionGuard._orig_connect = None
                OfflineExecutionGuard._orig_create_connection = None
            self._entered = False
