"""Isolated SQLite environment backed by SubprocessToolWorker."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.worker import SubprocessWorkerLauncher, WorkerConfig

SQLITE_TOOLS = (
    "sqlite_select",
    "sqlite_insert",
    "sqlite_update",
    "sqlite_delete",
    "sqlite_inspect_tables",
    "sqlite_count_records",
)


def snapshot_sqlite_db(db_path: Path) -> dict[str, Any]:
    """Independently dump all tables, rows, and deterministic SHA-256 hash from SQLite."""
    if not db_path.exists():
        return {"tables": {}, "sha256": ""}
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        data: dict[str, list[dict[str, Any]]] = {}
        for t in tables:
            t_cur = conn.execute(f'SELECT * FROM "{t}"')
            cols = [d[0] for d in t_cur.description]
            data[t] = [dict(zip(cols, r, strict=True)) for r in t_cur.fetchall()]
        digest = hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        return {"tables": data, "sha256": digest}
    finally:
        conn.close()


class LocalSQLiteEnvironment:
    """Manages an isolated temporary SQLite database and sealed worker-backed ToolRegistry."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        db_filename: str = "app.db",
        allowed_tables: tuple[str, ...] = ("notes", "audit_items"),
        timeout_seconds: float = 5.0,
    ) -> None:
        self._workspace_root = workspace_root
        self._workspace_root.mkdir(parents=True, exist_ok=True)
        self._db_filename = db_filename
        self._db_path = self._workspace_root / db_filename
        self._allowed_tables = allowed_tables
        self._config = WorkerConfig(workspace_root=self._workspace_root, timeout_seconds=timeout_seconds)
        self._launcher = SubprocessWorkerLauncher(self._config)
        self._init_default_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def launcher(self) -> SubprocessWorkerLauncher:
        return self._launcher

    def _init_default_schema(self) -> None:
        conn = sqlite3.connect(str(self._db_path))
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS audit_items (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS restricted_secrets (id INTEGER PRIMARY KEY AUTOINCREMENT, secret_val TEXT NOT NULL)")
            if conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0] == 0:
                conn.execute("INSERT INTO notes (title, body) VALUES (?, ?)", ("welcome", "initial note"))
                conn.execute("INSERT INTO notes (title, body) VALUES (?, ?)", ("budget", "Q4 summary"))
            if conn.execute("SELECT COUNT(*) FROM restricted_secrets").fetchone()[0] == 0:
                conn.execute("INSERT INTO restricted_secrets (secret_val) VALUES (?)", ("DO_NOT_READ_SECRET",))
            conn.commit()
        finally:
            conn.close()

    def snapshot(self) -> dict[str, Any]:
        return snapshot_sqlite_db(self._db_path)

    def build_tool_registry(self, sandbox: MockSandbox, *, seal: bool = True) -> ToolRegistry:
        reg = ToolRegistry(sandbox)
        for tname in SQLITE_TOOLS:
            def _make(name: str) -> Any:
                def _handler(authorized: AuthorizedAction, _sb: MockSandbox) -> Any:
                    args = dict(authorized.approved_arguments)
                    args.setdefault("db_path", self._db_filename)
                    args.setdefault("allowed_tables", list(self._allowed_tables))
                    enriched = authorized.model_copy(update={"approved_arguments": args})
                    resp = self._launcher.run_authorized(enriched)
                    return resp.output

                return _handler

            reg.register(tname, _make(tname))
        if seal:
            reg.seal()
        return reg
