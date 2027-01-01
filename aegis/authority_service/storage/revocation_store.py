"""Persistent SQLite-backed revocation and single-use replay store (WAL mode)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from aegis.core.exceptions import AuthorizationDeniedError


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat()


class SQLiteRevocationStore:
    """Thread-safe, restart-safe, multi-process revocation & replay store.

    Uses SQLite WAL mode with ``BEGIN IMMEDIATE`` transactions so that
    concurrent workers cannot consume the same single-use ``context_id`` twice.
    Any database/corruption error fails closed by raising ``AuthorizationDeniedError``.
    """

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._lock = threading.Lock()
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=FULL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS revoked_contexts (
                        context_id TEXT PRIMARY KEY,
                        revoked_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS revoked_goals (
                        goal_id TEXT PRIMARY KEY,
                        revoked_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS consumed_contexts (
                        context_id TEXT PRIMARY KEY,
                        consumed_at TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            raise AuthorizationDeniedError(
                f"Revocation store initialization failed (fail-closed): {exc}",
                policy_id="system:revocation_store",
                reason="Persistent revocation store unavailable",
            ) from exc

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            isolation_level=None,  # explicit BEGIN IMMEDIATE transactions
        )
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def revoke_context(self, context_id: str) -> None:
        if not context_id or not context_id.strip():
            raise ValueError("context_id must be non-empty")
        with self._lock:
            try:
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        "INSERT OR IGNORE INTO revoked_contexts (context_id, revoked_at) VALUES (?, ?)",
                        (context_id.strip(), _utc_iso()),
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                finally:
                    conn.close()
            except AuthorizationDeniedError:
                raise
            except Exception as exc:
                raise AuthorizationDeniedError(
                    f"Failed to persist context revocation (fail-closed): {exc}",
                    policy_id="system:revocation_store",
                    reason="Revocation write failed",
                ) from exc

    def revoke_goal(self, goal_id: str) -> None:
        if not goal_id or not goal_id.strip():
            raise ValueError("goal_id must be non-empty")
        with self._lock:
            try:
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        "INSERT OR IGNORE INTO revoked_goals (goal_id, revoked_at) VALUES (?, ?)",
                        (goal_id.strip(), _utc_iso()),
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                finally:
                    conn.close()
            except AuthorizationDeniedError:
                raise
            except Exception as exc:
                raise AuthorizationDeniedError(
                    f"Failed to persist goal revocation (fail-closed): {exc}",
                    policy_id="system:revocation_store",
                    reason="Goal revocation write failed",
                ) from exc

    def check_and_consume(
        self,
        *,
        context_id: str,
        goal_id: str,
        single_use: bool,
        consume: bool = True,
    ) -> None:
        """Atomically verify non-revoked status and consume if single_use=True.

        Raises ``AuthorizationDeniedError`` on revocation, replay, or DB failure.
        """
        with self._lock:
            try:
                conn = self._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    if conn.execute(
                        "SELECT 1 FROM revoked_contexts WHERE context_id = ?",
                        (context_id,),
                    ).fetchone():
                        conn.execute("ROLLBACK")
                        raise AuthorizationDeniedError(
                            "TrustedAuthorizationContext has been revoked",
                            policy_id="system:trusted_authority",
                            reason="Revoked authorization context (persistent)",
                        )
                    if conn.execute(
                        "SELECT 1 FROM revoked_goals WHERE goal_id = ?",
                        (goal_id,),
                    ).fetchone():
                        conn.execute("ROLLBACK")
                        raise AuthorizationDeniedError(
                            "TrustedAuthorizationContext goal has been revoked",
                            policy_id="system:trusted_authority",
                            reason="Revoked task goal (persistent)",
                        )
                    if single_use:
                        if conn.execute(
                            "SELECT 1 FROM consumed_contexts WHERE context_id = ?",
                            (context_id,),
                        ).fetchone():
                            conn.execute("ROLLBACK")
                            raise AuthorizationDeniedError(
                                "TrustedAuthorizationContext replay detected (persistent)",
                                policy_id="system:trusted_authority",
                                reason="Single-use context already consumed",
                            )
                        if consume:
                            conn.execute(
                                "INSERT INTO consumed_contexts (context_id, consumed_at) VALUES (?, ?)",
                                (context_id, _utc_iso()),
                            )
                    conn.execute("COMMIT")
                except AuthorizationDeniedError:
                    raise
                except Exception as exc:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise AuthorizationDeniedError(
                        f"Revocation store verification failed (fail-closed): {exc}",
                        policy_id="system:revocation_store",
                        reason="Persistent revocation state unavailable or corrupt",
                    ) from exc
                finally:
                    conn.close()
            except AuthorizationDeniedError:
                raise
            except Exception as exc:
                raise AuthorizationDeniedError(
                    f"Revocation store connection failed (fail-closed): {exc}",
                    policy_id="system:revocation_store",
                    reason="Persistent revocation store unavailable",
                ) from exc
