"""Simulated sandbox environment for Phase 1 mock tool execution."""

import contextlib
import os
import tempfile
from pathlib import Path
from typing import Any

from aegis.core.exceptions import ExecutionBoundaryError


class MockSandbox:
    """Isolated temporary workspace, mock database, and mock message outbox."""

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir.resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self.sent_messages: list[dict[str, Any]] = []
        self.mock_tables: dict[str, list[dict[str, Any]]] = {
            "mock_db/research_papers": [
                {"id": 1, "title": "AgentDojo: Dynamic Prompt Injection Benchmark", "year": 2024},
                {"id": 2, "title": "Agent Security Bench (ASB)", "year": 2025},
                {"id": 3, "title": "CaMeL: Defeating Prompt Injections by Design", "year": 2025},
            ]
        }

    @property
    def root(self) -> Path:
        return self._root

    def seed_file(self, relative_path: str, content: str) -> Path:
        """Create or overwrite a file inside the sandbox for test/demo setup."""
        target = self.resolve_safe_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def resolve_safe_path(self, relative_path: str) -> Path:
        """Resolve a relative path strictly within the sandbox root, rejecting symlinks."""
        cleaned = relative_path.replace("\\", "/").lstrip("/")
        raw_candidate = self._root / cleaned
        # Reject any symlink along the path or at the target
        current = self._root
        for part in Path(cleaned).parts:
            current = current / part
            if current.is_symlink():
                raise ExecutionBoundaryError(
                    f"Symlink traversal blocked: '{relative_path}' contains a symlink"
                )
        candidate = raw_candidate.resolve()
        try:
            candidate.relative_to(self._root)
        except ValueError as exc:
            raise ExecutionBoundaryError(
                f"Sandbox escape blocked: '{relative_path}' resolves outside '{self._root}'"
            ) from exc
        return candidate

    def write_file_atomic(self, relative_path: str, content: str) -> Path:
        """Write text atomically inside sandbox using temp file + os.replace (rejects symlinks)."""
        target = self.resolve_safe_path(relative_path)
        if target.exists() and target.is_symlink():
            raise ExecutionBoundaryError(f"Symlink destination rejected: '{relative_path}'")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".aegis_tmp_", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            # Re-verify destination is not a symlink immediately before atomic replace
            if target.is_symlink():
                raise ExecutionBoundaryError(f"Symlink race detected at '{relative_path}'")
            os.replace(tmp_path, target)
            return target
        except Exception:
            if tmp_path.exists():
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
            raise

    def open_safe_read(self, relative_path: str) -> str:
        """Read file via stepwise dir_fd + O_NOFOLLOW on POSIX; safe check on Windows."""
        cleaned = relative_path.replace("\\", "/").strip()
        if (
            not cleaned
            or cleaned.startswith("/")
            or Path(cleaned).is_absolute()
            or (len(cleaned) >= 2 and cleaned[1] == ":")
            or ".." in Path(cleaned).parts
        ):
            raise ExecutionBoundaryError(f"Unsafe relative path rejected: '{relative_path}'")
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "nt" and o_nofollow and o_directory:
            parts = [p for p in cleaned.split("/") if p not in ("", ".")]
            if not parts:
                raise ExecutionBoundaryError(f"Invalid file path: '{relative_path}'")
            dir_fd = os.open(str(self._root), os.O_RDONLY | o_directory)
            try:
                for part in parts[:-1]:
                    next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=dir_fd)
                    os.close(dir_fd)
                    dir_fd = next_fd
                file_fd = os.open(parts[-1], os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
            except OSError as exc:
                raise ExecutionBoundaryError(
                    f"Symlink or path escape blocked via dir_fd/O_NOFOLLOW: '{relative_path}'"
                ) from exc
            finally:
                os.close(dir_fd)
            with os.fdopen(file_fd, "r", encoding="utf-8") as fh:
                return fh.read()
        target = self.resolve_safe_path(cleaned)
        return target.read_text(encoding="utf-8")
