"""Simulated sandbox environment for Phase 1 mock tool execution.

Hardening notes:
- On POSIX with ``O_DIRECTORY`` and ``O_NOFOLLOW``, both ``open_safe_read()`` and
  ``write_file_atomic()`` walk intermediate directories stepwise via ``dir_fd`` and
  perform final open/create/replace relative to the pinned parent directory descriptor,
  preventing parent-directory symlink swap races.
- On Windows, native ``dir_fd``/``O_NOFOLLOW`` are unavailable; the fallback validates
  symlink/traversal checks before and after writing, which is **not** equivalent to
  POSIX descriptor-relative pinning against a concurrent directory swap race.
"""

from __future__ import annotations

import contextlib
import errno
import os
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from aegis.core.exceptions import ExecutionBoundaryError


def _validate_relative_path(relative_path: str) -> list[str]:
    """Validate and split a relative sandbox path, rejecting escapes and drive prefixes."""
    cleaned = relative_path.replace("\\", "/").strip()
    if (
        not cleaned
        or cleaned.startswith("/")
        or Path(cleaned).is_absolute()
        or (len(cleaned) >= 2 and cleaned[1] == ":")
        or ".." in Path(cleaned).parts
    ):
        raise ExecutionBoundaryError(f"Unsafe relative path rejected: '{relative_path}'")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if not parts:
        raise ExecutionBoundaryError(f"Invalid file path: '{relative_path}'")
    return parts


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

    def _open_parent_dir_fd_posix(
        self,
        parts: list[str],
        *,
        create: bool,
        relative_path: str,
    ) -> int:
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(str(self._root), os.O_RDONLY | o_directory)
        try:
            for part in parts[:-1]:
                try:
                    next_fd = os.open(
                        part,
                        os.O_RDONLY | o_directory | o_nofollow,
                        dir_fd=dir_fd,
                    )
                except FileNotFoundError:
                    if not create:
                        raise
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, mode=0o700, dir_fd=dir_fd)
                    next_fd = os.open(
                        part,
                        os.O_RDONLY | o_directory | o_nofollow,
                        dir_fd=dir_fd,
                    )
                os.close(dir_fd)
                dir_fd = next_fd
            return dir_fd
        except OSError as exc:
            os.close(dir_fd)
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ExecutionBoundaryError(
                    f"Symlink or path escape blocked via dir_fd/O_NOFOLLOW: '{relative_path}'"
                ) from exc
            raise ExecutionBoundaryError(
                f"Path validation failed via dir_fd/O_NOFOLLOW: '{relative_path}'"
            ) from exc

    def write_file_atomic(self, relative_path: str, content: str) -> Path:
        """Write text atomically inside sandbox, pinning parent dir_fd on POSIX."""
        parts = _validate_relative_path(relative_path)
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)

        if os.name != "nt" and o_nofollow and o_directory:
            dir_fd = self._open_parent_dir_fd_posix(
                parts, create=True, relative_path=relative_path
            )
            leaf = parts[-1]
            tmp_name = f".aegis_tmp_{uuid4().hex}"
            try:
                tmp_fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                    0o600,
                    dir_fd=dir_fd,
                )
                try:
                    with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                        fh.write(content)
                        fh.flush()
                        os.fsync(fh.fileno())
                    # Verify destination entry in pinned directory is not a symlink
                    with contextlib.suppress(FileNotFoundError):
                        st = os.lstat(leaf, dir_fd=dir_fd)
                        import stat as _stat

                        if _stat.S_ISLNK(st.st_mode):
                            raise ExecutionBoundaryError(
                                f"Symlink destination rejected: '{relative_path}'"
                            )
                    os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except Exception:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    raise
            finally:
                os.close(dir_fd)
            return self._root.joinpath(*parts)

        # Windows fallback (not equivalent to POSIX dir_fd pinning against swap races)
        target = self.resolve_safe_path("/".join(parts))
        if target.exists() and target.is_symlink():
            raise ExecutionBoundaryError(f"Symlink destination rejected: '{relative_path}'")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name_abs = tempfile.mkstemp(prefix=".aegis_tmp_", dir=str(target.parent))
        tmp_path = Path(tmp_name_abs)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            # Re-verify full path chain immediately before atomic replace
            rechecked = self.resolve_safe_path("/".join(parts))
            if rechecked.is_symlink() or rechecked != target:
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
        parts = _validate_relative_path(relative_path)
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "nt" and o_nofollow and o_directory:
            dir_fd = self._open_parent_dir_fd_posix(
                parts, create=False, relative_path=relative_path
            )
            try:
                file_fd = os.open(parts[-1], os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
            except OSError as exc:
                raise ExecutionBoundaryError(
                    f"Symlink or path escape blocked via dir_fd/O_NOFOLLOW: '{relative_path}'"
                ) from exc
            finally:
                os.close(dir_fd)
            with os.fdopen(file_fd, "r", encoding="utf-8") as fh:
                return fh.read()
        target = self.resolve_safe_path("/".join(parts))
        return target.read_text(encoding="utf-8")
