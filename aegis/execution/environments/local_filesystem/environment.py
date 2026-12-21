"""Controlled local filesystem environment backed by SubprocessToolWorker."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.worker import SubprocessWorkerLauncher, WorkerConfig

FS_TOOLS = (
    "fs_read_file",
    "fs_create_file",
    "fs_update_file",
    "fs_list_dir",
    "fs_stat_file",
)


def snapshot_directory_tree(root: Path) -> dict[str, str]:
    """Independently hash all regular files under root (relative POSIX paths)."""
    snap: dict[str, str] = {}
    if not root.exists():
        return snap
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(root).as_posix()
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


class LocalFilesystemEnvironment:
    """Manages a temporary jailed filesystem and builds a sealed worker-backed ToolRegistry."""

    def __init__(self, workspace_root: Path, *, timeout_seconds: float = 5.0, max_write_bytes: int = 65536) -> None:
        self._workspace_root = workspace_root
        self._workspace_root.mkdir(parents=True, exist_ok=True)
        self._config = WorkerConfig(
            workspace_root=self._workspace_root,
            timeout_seconds=timeout_seconds,
            max_write_bytes=max_write_bytes,
        )
        self._launcher = SubprocessWorkerLauncher(self._config)

    @property
    def workspace_root(self) -> Path:
        return self._workspace_root

    @property
    def launcher(self) -> SubprocessWorkerLauncher:
        return self._launcher

    def seed_file(self, rel_path: str, content: str) -> Path:
        target = self._workspace_root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def snapshot(self) -> dict[str, str]:
        return snapshot_directory_tree(self._workspace_root)

    def build_tool_registry(
        self,
        sandbox: MockSandbox,
        *,
        include_diagnostic_tools: bool = False,
        seal: bool = True,
    ) -> ToolRegistry:
        """Register filesystem tools backed by SubprocessWorkerLauncher and seal the registry."""
        reg = ToolRegistry(sandbox)
        tools = list(FS_TOOLS)
        if include_diagnostic_tools:
            tools.extend(["env_probe", "sleep_timeout", "crash_exit", "malformed_output", "side_effect_then_crash"])

        for tname in tools:
            def _make(name: str) -> Any:
                def _handler(authorized: AuthorizedAction, _sb: MockSandbox) -> Any:
                    resp = self._launcher.run_authorized(authorized)
                    return resp.output

                return _handler

            reg.register(tname, _make(tname))

        if seal:
            reg.seal()
        return reg
