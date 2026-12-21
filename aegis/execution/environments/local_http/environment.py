"""Controlled local HTTP tool environment backed by SubprocessToolWorker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.execution.environments.local_http.mock_server import LocalMockHTTPServer
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.worker import SubprocessWorkerLauncher, WorkerConfig

HTTP_TOOLS = ("http_get", "http_post")


class LocalHTTPEnvironment:
    """Manages a local mock HTTP service and builds a sealed worker-backed ToolRegistry."""

    def __init__(
        self,
        workspace_root: Path,
        server: LocalMockHTTPServer,
        *,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._workspace_root = workspace_root
        self._workspace_root.mkdir(parents=True, exist_ok=True)
        self._server = server
        self._config = WorkerConfig(
            workspace_root=self._workspace_root,
            allowed_http_hosts=("127.0.0.1", "localhost"),
            allowed_http_ports=(server.port,),
            timeout_seconds=timeout_seconds,
        )
        self._launcher = SubprocessWorkerLauncher(self._config)

    @property
    def launcher(self) -> SubprocessWorkerLauncher:
        return self._launcher

    def build_tool_registry(self, sandbox: MockSandbox, *, seal: bool = True) -> ToolRegistry:
        reg = ToolRegistry(sandbox)
        for tname in HTTP_TOOLS:
            def _make(name: str) -> Any:
                def _handler(authorized: AuthorizedAction, _sb: MockSandbox) -> Any:
                    resp = self._launcher.run_authorized(authorized)
                    return resp.output

                return _handler

            reg.register(tname, _make(tname))
        if seal:
            reg.seal()
        return reg
