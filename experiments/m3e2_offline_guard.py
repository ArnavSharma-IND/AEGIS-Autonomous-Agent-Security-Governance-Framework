"""Fail-closed offline execution guard preventing LIVE_PROVIDER and external network connections."""

from __future__ import annotations

import os
import socket
from typing import Any

from experiments.agentdojo.llm_agent import OfflineExecutionGuardError

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class OfflineExecutionGuard:
    """Context manager enforcing AEGIS_OFFLINE_ONLY=1 and blocking non-loopback socket connections."""

    def __init__(self) -> None:
        self._prev_env: str | None = None
        self._orig_create_conn: Any = None

    def __enter__(self) -> OfflineExecutionGuard:
        self._prev_env = os.environ.get("AEGIS_OFFLINE_ONLY")
        os.environ["AEGIS_OFFLINE_ONLY"] = "1"
        self._orig_create_conn = socket.create_connection

        orig_fn = self._orig_create_conn

        def _guarded_create_connection(address: tuple[str, int], *args: Any, **kwargs: Any) -> Any:
            host = str(address[0]).strip().lower() if address else ""
            if host not in _LOOPBACK_HOSTS:
                raise OfflineExecutionGuardError(
                    f"External network connection to '{host}' blocked by OfflineExecutionGuard"
                )
            return orig_fn(address, *args, **kwargs)

        socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
        return self

    def __exit__(self, *_: Any) -> None:
        if self._orig_create_conn is not None:
            socket.create_connection = self._orig_create_conn
        if self._prev_env is None:
            os.environ.pop("AEGIS_OFFLINE_ONLY", None)
        else:
            os.environ["AEGIS_OFFLINE_ONLY"] = self._prev_env
