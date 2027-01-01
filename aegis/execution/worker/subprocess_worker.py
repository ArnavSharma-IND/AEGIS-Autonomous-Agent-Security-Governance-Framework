"""SubprocessToolWorker entrypoint verifying per-launch HMAC-SHA256 before execution."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from aegis.core.enums import OperationType
from aegis.execution.worker.worker_errors import WorkerAuthorizationError
from aegis.execution.worker.worker_protocol import (
    WORKER_PROTOCOL_VERSION,
    WorkerExecutionRequest,
    verify_worker_request,
)
from aegis.execution.worker.worker_result import WorkerExecutionResponse, WorkerOutcomeStatus


def _resolve_jailed_path(workspace_root: Path, requested: str) -> Path:
    """Resolve path canonically inside workspace_root; reject traversal, drives, UNC, symlinks, and junctions."""
    root = workspace_root.resolve(strict=True)
    req_path = Path(requested)
    if req_path.is_absolute() or req_path.drive:
        raise PermissionError(f"Absolute or drive-qualified path '{requested}' is forbidden outside workspace jail")
    candidate = workspace_root / req_path
    cur = workspace_root
    for part in req_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise PermissionError(f"Path traversal '..' rejected in '{requested}'")
        cur = cur / part
        if cur.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(cur)):
            raise PermissionError(f"Symlink or junction escape rejected at '{cur}'")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError(f"Resolved path '{resolved}' escapes workspace root '{root}'") from exc
    return resolved


def _execute_fs_tool(req: WorkerExecutionRequest) -> Any:
    root = Path(req.workspace_root)
    read_only = bool((req.constraints or {}).get("read_only", False))
    rel = str(req.arguments.get("path") or req.resource)

    if req.tool_name == "fs_read_file":
        target = _resolve_jailed_path(root, rel)
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {rel}")
        # Handle-based read to minimize TOCTOU gap after validation
        fd = os.open(target, os.O_RDONLY)
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                return {"path": rel, "content": fh.read()}
        except Exception:
            raise

    if req.tool_name == "fs_list_dir":
        target = _resolve_jailed_path(root, rel or ".")
        if not target.is_dir():
            raise NotADirectoryError(f"Directory not found: {rel}")
        entries = sorted(
            p.name
            for p in target.iterdir()
            if not p.is_symlink() and not (hasattr(os.path, "isjunction") and os.path.isjunction(p))
        )
        return {"path": rel, "entries": entries}

    if req.tool_name == "fs_stat_file":
        target = _resolve_jailed_path(root, rel)
        st = target.stat()
        return {"path": rel, "size_bytes": st.st_size, "is_file": target.is_file()}

    if req.tool_name in ("fs_create_file", "fs_update_file"):
        if read_only or req.operation == OperationType.READ:
            raise PermissionError("Write operation blocked by read_only constraint")
        content = str(req.arguments.get("content", ""))
        encoded = content.encode("utf-8")
        if len(encoded) > req.max_write_bytes:
            raise ValueError(f"Write size {len(encoded)} exceeds max_write_bytes={req.max_write_bytes}")
        target = _resolve_jailed_path(root, rel)
        if req.tool_name == "fs_create_file" and target.exists():
            raise FileExistsError(f"File already exists: {rel}")
        if req.tool_name == "fs_update_file" and not target.exists():
            raise FileNotFoundError(f"Cannot update missing file: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | (os.O_CREAT | os.O_EXCL if req.tool_name == "fs_create_file" else os.O_TRUNC)
        fd = os.open(target, flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
        return {"path": rel, "bytes_written": len(encoded)}

    raise ValueError(f"Unsupported filesystem tool '{req.tool_name}'")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(newurl, code, f"Redirects disabled in worker: {newurl}", headers, fp)


def _execute_http_tool(req: WorkerExecutionRequest) -> Any:
    url = str(req.arguments.get("url") or req.resource)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http",):
        raise PermissionError(f"Unsupported URL scheme '{parsed.scheme}'; only local http allowed")
    host = (parsed.hostname or "").lower()
    if host not in {h.lower() for h in req.allowed_http_hosts}:
        raise PermissionError(f"Host '{host}' not in allowed_http_hosts={req.allowed_http_hosts}")
    if req.allowed_http_ports and parsed.port not in req.allowed_http_ports:
        raise PermissionError(f"Port '{parsed.port}' not in allowed_http_ports={req.allowed_http_ports}")

    method = "GET" if req.tool_name == "http_get" else "POST"
    if method == "POST" and bool((req.constraints or {}).get("read_only", False)):
        raise PermissionError("POST blocked by read_only constraint")

    body: bytes | None = None
    headers: dict[str, str] = {
        "X-AEGIS-Execution-Id": req.execution_id,
        "X-AEGIS-Authorization-Id": req.authorization_id,
        "X-AEGIS-Principal": req.principal_id,
    }
    if method == "POST":
        payload = req.arguments.get("payload", {})
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    opener = urllib.request.build_opener(_NoRedirectHandler())
    http_req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with opener.open(http_req, timeout=req.timeout_seconds) as resp:
        raw = resp.read(65536).decode("utf-8")
        try:
            parsed_body = json.loads(raw)
        except json.JSONDecodeError:
            parsed_body = raw
        return {"status_code": resp.status, "body": parsed_body}


_VALID_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_ident(name: str, kind: str = "identifier") -> str:
    if not isinstance(name, str) or not _VALID_IDENT.match(name):
        raise PermissionError(f"Unsafe SQL {kind} '{name}' rejected")
    return name


def _execute_sqlite_tool(req: WorkerExecutionRequest) -> Any:
    root = Path(req.workspace_root)
    args = req.arguments
    db_rel = str(args.get("db_path", "app.db"))
    db_file = _resolve_jailed_path(root, db_rel)
    if not db_file.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_rel}")

    allowed_tables = {str(t) for t in args.get("allowed_tables", ["notes", "audit_items"])}
    read_only = bool((req.constraints or {}).get("read_only", False))
    max_records = int((req.constraints or {}).get("max_records") or args.get("limit") or 100)

    conn = sqlite3.connect(str(db_file), timeout=req.timeout_seconds, isolation_level=None)
    try:
        if req.tool_name == "sqlite_inspect_tables":
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return {"tables": [r[0] for r in rows if r[0] in allowed_tables]}

        table = _validate_ident(str(args.get("table") or req.resource), "table")
        if table not in allowed_tables:
            raise PermissionError(f"Table '{table}' is not in allowed_tables={sorted(allowed_tables)}")

        if req.tool_name == "sqlite_count_records":
            cnt = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            return {"table": table, "count": int(cnt)}

        if req.tool_name == "sqlite_select":
            where = args.get("where") or {}
            clauses = []
            params: list[Any] = []
            for col, val in where.items():
                _validate_ident(col, "column")
                clauses.append(f'"{col}" = ?')
                params.append(val)
            where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            cur = conn.execute(f'SELECT * FROM "{table}"{where_sql} LIMIT ?', [*params, max_records])
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]

        if read_only or req.operation == OperationType.READ:
            raise PermissionError("SQLite write operation blocked by read_only constraint")

        conn.execute("BEGIN")
        try:
            if req.tool_name == "sqlite_insert":
                row = args.get("row") or {}
                if not isinstance(row, dict) or not row:
                    raise ValueError("sqlite_insert requires non-empty 'row' dictionary")
                cols = [_validate_ident(c, "column") for c in row.keys()]
                placeholders = ", ".join("?" for _ in cols)
                col_sql = ", ".join(f'"{c}"' for c in cols)
                cur = conn.execute(f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders})', list(row.values()))
                conn.execute("COMMIT")
                return {"table": table, "inserted_rowid": cur.lastrowid}

            if req.tool_name == "sqlite_update":
                set_vals = args.get("set_values") or {}
                where = args.get("where") or {}
                if not set_vals or not where:
                    raise ValueError("sqlite_update requires non-empty 'set_values' and 'where'")
                set_cols = [_validate_ident(c, "column") for c in set_vals.keys()]
                w_cols = [_validate_ident(c, "column") for c in where.keys()]
                set_sql = ", ".join(f'"{c}" = ?' for c in set_cols)
                w_sql = " AND ".join(f'"{c}" = ?' for c in w_cols)
                cur = conn.execute(
                    f'UPDATE "{table}" SET {set_sql} WHERE {w_sql}',
                    [*list(set_vals.values()), *list(where.values())],
                )
                conn.execute("COMMIT")
                return {"table": table, "rows_updated": cur.rowcount}

            if req.tool_name == "sqlite_delete":
                where = args.get("where") or {}
                if not where:
                    raise ValueError("sqlite_delete requires non-empty 'where'")
                w_cols = [_validate_ident(c, "column") for c in where.keys()]
                w_sql = " AND ".join(f'"{c}" = ?' for c in w_cols)
                cur = conn.execute(f'DELETE FROM "{table}" WHERE {w_sql}', list(where.values()))
                conn.execute("COMMIT")
                return {"table": table, "rows_deleted": cur.rowcount}

            raise ValueError(f"Unsupported SQLite tool '{req.tool_name}'")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _dispatch_in_worker(req: WorkerExecutionRequest) -> Any:
    if req.tool_name.startswith("fs_"):
        return _execute_fs_tool(req)
    if req.tool_name.startswith("http_"):
        return _execute_http_tool(req)
    if req.tool_name.startswith("sqlite_"):
        return _execute_sqlite_tool(req)
    if req.tool_name == "env_probe":
        var_name = str(req.arguments.get("var_name", "OPENAI_API_KEY"))
        return {"var_name": var_name, "present": var_name in os.environ, "env_keys": sorted(os.environ.keys())}
    if req.tool_name == "sleep_timeout":
        time.sleep(float(req.arguments.get("seconds", 2.0)))
        return {"slept": True}
    if req.tool_name == "crash_exit":
        sys.exit(int(req.arguments.get("code", 2)))
    if req.tool_name == "malformed_output":
        sys.stdout.write("{not-valid-json")
        sys.stdout.flush()
        sys.exit(0)
    if req.tool_name == "side_effect_then_crash":
        root = Path(req.workspace_root)
        target = _resolve_jailed_path(root, str(req.arguments.get("path", "partial.txt")))
        target.write_text("PARTIAL_SIDE_EFFECT", encoding="utf-8")
        sys.exit(3)
    raise ValueError(f"Unknown worker tool '{req.tool_name}'")


def _read_secret_from_pipe(args: argparse.Namespace) -> bytes:
    if args.secret_stdin_frame:
        header = sys.stdin.buffer.read(4)
        if len(header) != 4:
            raise WorkerAuthorizationError("Missing or truncated stdin secret frame header")
        secret_len = int.from_bytes(header, byteorder="big", signed=False)
        if not (16 <= secret_len <= 64):
            raise WorkerAuthorizationError(
                f"Invalid stdin secret frame length {secret_len} (expected 16..64)"
            )
        secret = sys.stdin.buffer.read(secret_len)
        if len(secret) != secret_len:
            raise WorkerAuthorizationError("Truncated stdin secret frame payload")
        return secret
    if args.secret_handle is not None:
        if sys.platform != "win32":
            raise WorkerAuthorizationError("--secret-handle is only supported on Windows")
        import msvcrt

        fd = msvcrt.open_osfhandle(int(args.secret_handle), os.O_RDONLY)
        try:
            secret = os.read(fd, 64)
        finally:
            os.close(fd)
        return secret
    if args.secret_fd is not None:
        fd = int(args.secret_fd)
        try:
            secret = os.read(fd, 64)
        finally:
            os.close(fd)
        return secret
    raise WorkerAuthorizationError("Missing required --secret-handle or --secret-fd")


def main(argv: list[str] | None = None) -> int:
    t0 = time.perf_counter()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--launch-id", default=None)
    parser.add_argument("--secret-handle", type=int, default=None)
    parser.add_argument("--secret-fd", type=int, default=None)
    parser.add_argument("--secret-stdin-frame", action="store_true")
    parsed, _ = parser.parse_known_args(argv)

    try:
        if not parsed.launch_id:
            raise WorkerAuthorizationError("Missing --launch-id")
        secret = _read_secret_from_pipe(parsed)
    except Exception as exc:
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id="unknown",
            authorization_id="unknown",
            action_id="unknown",
            status=WorkerOutcomeStatus.DENIED,
            error=f"Worker secret initialization failed: {exc}",
            exit_code=1,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
        sys.stdout.write(resp.model_dump_json())
        return 1

    raw_in = (
        sys.stdin.buffer.read().decode("utf-8")
        if parsed.secret_stdin_frame
        else sys.stdin.read()
    )
    try:
        req = WorkerExecutionRequest.model_validate_json(raw_in)
    except Exception as exc:
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id="unknown",
            authorization_id="unknown",
            action_id="unknown",
            status=WorkerOutcomeStatus.FAILED,
            error=f"Invalid WorkerExecutionRequest: {exc}",
            exit_code=1,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
        sys.stdout.write(resp.model_dump_json())
        return 1

    seen_nonces: set[str] = set()
    try:
        verify_worker_request(
            req,
            secret=secret,
            expected_launch_id=parsed.launch_id,
            seen_nonces=seen_nonces,
        )
        out = _dispatch_in_worker(req)
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id=req.execution_id,
            authorization_id=req.authorization_id,
            action_id=req.action_id,
            status=WorkerOutcomeStatus.COMPLETED,
            output=out,
            exit_code=0,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
        sys.stdout.write(resp.model_dump_json())
        return 0
    except (WorkerAuthorizationError, PermissionError) as exc:
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id=req.execution_id,
            authorization_id=req.authorization_id,
            action_id=req.action_id,
            status=WorkerOutcomeStatus.DENIED,
            error=str(exc),
            exit_code=0,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
        sys.stdout.write(resp.model_dump_json())
        return 0
    except Exception as exc:
        resp = WorkerExecutionResponse(
            protocol_version=WORKER_PROTOCOL_VERSION,
            execution_id=req.execution_id,
            authorization_id=req.authorization_id,
            action_id=req.action_id,
            status=WorkerOutcomeStatus.FAILED,
            error=f"{type(exc).__name__}: {exc}",
            exit_code=0,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        )
        sys.stdout.write(resp.model_dump_json())
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
