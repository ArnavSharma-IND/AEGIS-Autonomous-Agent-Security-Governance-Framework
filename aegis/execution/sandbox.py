"""Simulated sandbox environment for Phase 1 mock tool execution."""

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
