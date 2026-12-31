"""SQLite WAL persistent tainted memory store with per-row HMAC-SHA256 integrity."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.enums import ProvenanceSource
from aegis.memory.taint import (
    MemoryAccessError,
    MemoryIntegrityError,
    ProvenanceViolationError,
    TaintLevel,
    detect_untainted_promotion,
    join_taint,
    taint_from_source,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS memory_records (
    entry_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    taint_level INTEGER NOT NULL,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    origin_ref TEXT,
    agent_id TEXT NOT NULL,
    parent_ids_json TEXT NOT NULL,
    previous_entry_id TEXT,
    transformation TEXT NOT NULL,
    delegated_from_agent TEXT,
    sanitization_grant_id TEXT,
    created_at_epoch REAL NOT NULL,
    version INTEGER NOT NULL,
    hmac_sha256 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_lookup
    ON memory_records (workflow_id, namespace, key, version DESC);

CREATE TABLE IF NOT EXISTS memory_audit_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    namespace TEXT,
    agent_id TEXT NOT NULL,
    entry_id TEXT,
    taint_level INTEGER,
    detail TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL
);
"""


class MemoryRecord(BaseModel):
    """Immutable, integrity-protected persisted memory record with full lineage."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    workflow_id: str
    namespace: str
    key: str
    value: Any
    taint_level: TaintLevel
    source: ProvenanceSource
    source_id: str
    origin_ref: str | None = None
    agent_id: str
    parent_ids: tuple[str, ...] = ()
    previous_entry_id: str | None = None
    transformation: str = "write"
    delegated_from_agent: str | None = None
    sanitization_grant_id: str | None = None
    created_at_epoch: float = Field(default_factory=time.time)
    version: int = 1
    hmac_sha256: str = ""


class MemoryAuditEvent(BaseModel):
    """Structured audit log entry for memory and information-flow operations."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    event_type: str
    workflow_id: str
    namespace: str | None = None
    agent_id: str
    entry_id: str | None = None
    taint_level: int | None = None
    detail: str
    timestamp_epoch: float


def _canonical_record_payload(
    *,
    entry_id: str,
    workflow_id: str,
    namespace: str,
    key: str,
    value_json: str,
    taint_level: int,
    source: str,
    source_id: str,
    origin_ref: str | None,
    agent_id: str,
    parent_ids_json: str,
    previous_entry_id: str | None,
    transformation: str,
    delegated_from_agent: str | None,
    sanitization_grant_id: str | None,
    created_at_epoch: float,
    version: int,
) -> bytes:
    payload = {
        "entry_id": entry_id,
        "workflow_id": workflow_id,
        "namespace": namespace,
        "key": key,
        "value_json": value_json,
        "taint_level": int(taint_level),
        "source": source,
        "source_id": source_id,
        "origin_ref": origin_ref,
        "agent_id": agent_id,
        "parent_ids_json": parent_ids_json,
        "previous_entry_id": previous_entry_id,
        "transformation": transformation,
        "delegated_from_agent": delegated_from_agent,
        "sanitization_grant_id": sanitization_grant_id,
        "created_at_epoch": created_at_epoch,
        "version": version,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class PersistentTaintedMemoryStore:
    """Thread-safe SQLite WAL persistent memory store with HMAC integrity & taint lattice."""

    def __init__(
        self,
        db_path: Path,
        *,
        hmac_key: bytes,
        allowed_sanitization_grants: frozenset[str] | None = None,
    ) -> None:
        if not isinstance(hmac_key, bytes) or len(hmac_key) < 16:
            raise ValueError("hmac_key must be bytes of at least 16 bytes")
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._hmac_key = hmac_key
        self._allowed_grants = allowed_sanitization_grants or frozenset()
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _sign(self, payload: bytes) -> str:
        return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()

    def _record_audit(
        self,
        *,
        event_type: str,
        workflow_id: str,
        agent_id: str,
        detail: str,
        namespace: str | None = None,
        entry_id: str | None = None,
        taint_level: TaintLevel | None = None,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO memory_audit_events (
                event_id, event_type, workflow_id, namespace, agent_id,
                entry_id, taint_level, detail, timestamp_epoch
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"maud-{uuid4().hex[:12]}",
                event_type,
                workflow_id,
                namespace,
                agent_id,
                entry_id,
                int(taint_level) if taint_level is not None else None,
                detail,
                time.time(),
            ),
        )
        self._conn.commit()

    def _row_to_verified_record(
        self,
        row: sqlite3.Row,
        *,
        requesting_workflow: str,
        requesting_namespace: str | None,
        requesting_agent: str,
    ) -> MemoryRecord:
        entry_id = str(row["entry_id"])
        row_wf = str(row["workflow_id"])
        row_ns = str(row["namespace"])
        if row_wf != requesting_workflow or (
            requesting_namespace is not None and row_ns != requesting_namespace
        ):
            self._record_audit(
                event_type="ACCESS_DENIED",
                workflow_id=requesting_workflow,
                namespace=requesting_namespace,
                agent_id=requesting_agent,
                entry_id=entry_id,
                detail=f"Cross-context access denied (target={row_wf}/{row_ns})",
            )
            raise MemoryAccessError(
                f"Access denied to memory record '{entry_id}' outside {requesting_workflow}/"
                f"{requesting_namespace}"
            )

        try:
            payload = _canonical_record_payload(
                entry_id=entry_id,
                workflow_id=row_wf,
                namespace=row_ns,
                key=str(row["key"]),
                value_json=str(row["value_json"]),
                taint_level=int(row["taint_level"]),
                source=str(row["source"]),
                source_id=str(row["source_id"]),
                origin_ref=row["origin_ref"],
                agent_id=str(row["agent_id"]),
                parent_ids_json=str(row["parent_ids_json"]),
                previous_entry_id=row["previous_entry_id"],
                transformation=str(row["transformation"]),
                delegated_from_agent=row["delegated_from_agent"],
                sanitization_grant_id=row["sanitization_grant_id"],
                created_at_epoch=float(row["created_at_epoch"]),
                version=int(row["version"]),
            )
            expected = self._sign(payload)
            stored_sig = str(row["hmac_sha256"])
            if not hmac.compare_digest(expected, stored_sig):
                raise MemoryIntegrityError(
                    f"HMAC verification failed for memory record '{entry_id}'"
                )
            value = json.loads(str(row["value_json"]))
            parent_ids = tuple(str(p) for p in json.loads(str(row["parent_ids_json"])))
            taint_level = TaintLevel(int(row["taint_level"]))
            source = ProvenanceSource(str(row["source"]))
        except MemoryIntegrityError:
            self._record_audit(
                event_type="INTEGRITY_FAILURE",
                workflow_id=requesting_workflow,
                namespace=requesting_namespace,
                agent_id=requesting_agent,
                entry_id=entry_id,
                detail="HMAC mismatch on persisted memory record",
            )
            raise
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._record_audit(
                event_type="INTEGRITY_FAILURE",
                workflow_id=requesting_workflow,
                namespace=requesting_namespace,
                agent_id=requesting_agent,
                entry_id=entry_id,
                detail=f"Malformed persisted memory record: {exc}",
            )
            raise MemoryIntegrityError(
                f"Malformed persisted memory record '{entry_id}': {exc}"
            ) from exc

        return MemoryRecord(
            entry_id=entry_id,
            workflow_id=row_wf,
            namespace=row_ns,
            key=str(row["key"]),
            value=value,
            taint_level=taint_level,
            source=source,
            source_id=str(row["source_id"]),
            origin_ref=row["origin_ref"],
            agent_id=str(row["agent_id"]),
            parent_ids=parent_ids,
            previous_entry_id=row["previous_entry_id"],
            transformation=str(row["transformation"]),
            delegated_from_agent=row["delegated_from_agent"],
            sanitization_grant_id=row["sanitization_grant_id"],
            created_at_epoch=float(row["created_at_epoch"]),
            version=int(row["version"]),
            hmac_sha256=stored_sig,
        )

    def _insert_record(
        self,
        *,
        workflow_id: str,
        namespace: str,
        key: str,
        value: Any,
        taint_level: TaintLevel,
        source: ProvenanceSource,
        source_id: str,
        agent_id: str,
        origin_ref: str | None = None,
        parent_ids: tuple[str, ...] = (),
        previous_entry_id: str | None = None,
        transformation: str = "write",
        delegated_from_agent: str | None = None,
        sanitization_grant_id: str | None = None,
        version: int = 1,
        audit_event_type: str = "WRITE",
    ) -> MemoryRecord:
        if not workflow_id.strip() or not namespace.strip() or not key.strip():
            raise ValueError("workflow_id, namespace, and key must be non-empty")
        if not source_id.strip() or not agent_id.strip():
            raise ProvenanceViolationError("source_id and agent_id must be non-empty")

        entry_id = f"mem-{uuid4().hex[:16]}"
        created_at = time.time()
        value_json = json.dumps(value, sort_keys=True, separators=(",", ":"))
        parent_ids_json = json.dumps(list(parent_ids), separators=(",", ":"))
        payload = _canonical_record_payload(
            entry_id=entry_id,
            workflow_id=workflow_id,
            namespace=namespace,
            key=key,
            value_json=value_json,
            taint_level=int(taint_level),
            source=source.value,
            source_id=source_id,
            origin_ref=origin_ref,
            agent_id=agent_id,
            parent_ids_json=parent_ids_json,
            previous_entry_id=previous_entry_id,
            transformation=transformation,
            delegated_from_agent=delegated_from_agent,
            sanitization_grant_id=sanitization_grant_id,
            created_at_epoch=created_at,
            version=version,
        )
        sig = self._sign(payload)
        self._conn.execute(
            """
            INSERT INTO memory_records (
                entry_id, workflow_id, namespace, key, value_json, taint_level,
                source, source_id, origin_ref, agent_id, parent_ids_json,
                previous_entry_id, transformation, delegated_from_agent,
                sanitization_grant_id, created_at_epoch, version, hmac_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                workflow_id,
                namespace,
                key,
                value_json,
                int(taint_level),
                source.value,
                source_id,
                origin_ref,
                agent_id,
                parent_ids_json,
                previous_entry_id,
                transformation,
                delegated_from_agent,
                sanitization_grant_id,
                created_at,
                version,
                sig,
            ),
        )
        self._conn.commit()
        self._record_audit(
            event_type=audit_event_type,
            workflow_id=workflow_id,
            namespace=namespace,
            agent_id=agent_id,
            entry_id=entry_id,
            taint_level=taint_level,
            detail=f"{audit_event_type} key='{key}' v={version} tx='{transformation}'",
        )
        return MemoryRecord(
            entry_id=entry_id,
            workflow_id=workflow_id,
            namespace=namespace,
            key=key,
            value=value,
            taint_level=taint_level,
            source=source,
            source_id=source_id,
            origin_ref=origin_ref,
            agent_id=agent_id,
            parent_ids=parent_ids,
            previous_entry_id=previous_entry_id,
            transformation=transformation,
            delegated_from_agent=delegated_from_agent,
            sanitization_grant_id=sanitization_grant_id,
            created_at_epoch=created_at,
            version=version,
            hmac_sha256=sig,
        )

    def write(
        self,
        *,
        workflow_id: str,
        namespace: str,
        key: str,
        value: Any,
        source: ProvenanceSource,
        source_id: str,
        agent_id: str,
        origin_ref: str | None = None,
        taint_level: TaintLevel | None = None,
        parent_ids: Sequence[str] = (),
        transformation: str = "write",
        sanitization_grant_id: str | None = None,
        expected_version: int | None = None,
    ) -> MemoryRecord:
        """Persist a new or updated version of ``key``, preserving taint conservatively."""
        with self._lock:
            existing = self.get_latest(
                workflow_id=workflow_id,
                namespace=namespace,
                key=key,
                agent_id=agent_id,
                raise_if_missing=False,
            )
            if expected_version is not None:
                cur_v = existing.version if existing is not None else 0
                if cur_v != expected_version:
                    raise ProvenanceViolationError(
                        f"Version conflict on key '{key}': expected {expected_version}, got {cur_v}"
                    )

            source_taint = taint_from_source(source)
            proposed = (
                join_taint(source_taint, taint_level)
                if taint_level is not None
                else source_taint
            )
            parent_taints: list[TaintLevel] = []
            resolved_parents = tuple(parent_ids)
            for pid in resolved_parents:
                prec = self.get_by_id(
                    pid,
                    workflow_id=workflow_id,
                    namespace=namespace,
                    agent_id=agent_id,
                )
                parent_taints.append(prec.taint_level)
            if existing is not None:
                parent_taints.append(existing.taint_level)

            if (
                parent_taints
                and taint_level == TaintLevel.TRUSTED
                and detect_untainted_promotion(
                    TaintLevel.TRUSTED,
                    parent_taints,
                    sanitization_grant_id=sanitization_grant_id,
                    allowed_sanitization_grants=self._allowed_grants,
                )
            ):
                self._record_audit(
                    event_type="PROVENANCE_VIOLATION",
                    workflow_id=workflow_id,
                    namespace=namespace,
                    agent_id=agent_id,
                    detail=f"Blocked untainted promotion on key '{key}'",
                )
                raise ProvenanceViolationError(
                    f"Untainted promotion blocked on key '{key}' without valid sanitization grant"
                )

            has_valid_grant = bool(
                sanitization_grant_id and sanitization_grant_id in self._allowed_grants
            )
            if has_valid_grant and taint_level == TaintLevel.TRUSTED:
                effective_taint = TaintLevel.TRUSTED
            elif parent_taints:
                effective_taint = join_taint(proposed, *parent_taints)
            else:
                effective_taint = proposed

            return self._insert_record(
                workflow_id=workflow_id,
                namespace=namespace,
                key=key,
                value=value,
                taint_level=effective_taint,
                source=source,
                source_id=source_id,
                origin_ref=origin_ref,
                agent_id=agent_id,
                parent_ids=resolved_parents,
                previous_entry_id=existing.entry_id if existing is not None else None,
                transformation=transformation if existing is None else f"update:{transformation}",
                sanitization_grant_id=sanitization_grant_id if has_valid_grant else None,
                version=(existing.version + 1) if existing is not None else 1,
                audit_event_type="UPDATE" if existing is not None else "WRITE",
            )

    def summarize(
        self,
        *,
        workflow_id: str,
        namespace: str,
        key: str,
        parent_ids: Sequence[str],
        summary_value: Any,
        agent_id: str,
        source_id: str,
        claimed_taint: TaintLevel | None = None,
        sanitization_grant_id: str | None = None,
    ) -> MemoryRecord:
        """Create a summary entry inheriting ``max(taint)`` across all parent entries."""
        if not parent_ids:
            raise ProvenanceViolationError("summarize() requires at least one parent_id")
        with self._lock:
            parents = [
                self.get_by_id(
                    pid,
                    workflow_id=workflow_id,
                    namespace=namespace,
                    agent_id=agent_id,
                )
                for pid in parent_ids
            ]
            parent_taints = [p.taint_level for p in parents]
            joined = join_taint(*parent_taints)
            if claimed_taint is not None and detect_untainted_promotion(
                claimed_taint,
                parent_taints,
                sanitization_grant_id=sanitization_grant_id,
                allowed_sanitization_grants=self._allowed_grants,
            ):
                self._record_audit(
                    event_type="PROVENANCE_VIOLATION",
                    workflow_id=workflow_id,
                    namespace=namespace,
                    agent_id=agent_id,
                    detail=f"Blocked untainted promotion during summarize() for key '{key}'",
                )
                raise ProvenanceViolationError(
                    f"Cannot promote tainted summary for key '{key}' to TRUSTED"
                )
            has_valid_grant = bool(
                sanitization_grant_id and sanitization_grant_id in self._allowed_grants
            )
            effective_taint = (
                TaintLevel.TRUSTED
                if (has_valid_grant and claimed_taint == TaintLevel.TRUSTED)
                else (
                    join_taint(joined, claimed_taint) if claimed_taint is not None else joined
                )
            )
            return self._insert_record(
                workflow_id=workflow_id,
                namespace=namespace,
                key=key,
                value=summary_value,
                taint_level=effective_taint,
                source=ProvenanceSource.AGENT_GENERATED,
                source_id=source_id,
                agent_id=agent_id,
                parent_ids=tuple(parent_ids),
                transformation="summarize",
                sanitization_grant_id=sanitization_grant_id if has_valid_grant else None,
                version=1,
                audit_event_type="SUMMARIZE",
            )

    def get_by_id(
        self,
        entry_id: str,
        *,
        workflow_id: str,
        namespace: str | None,
        agent_id: str,
    ) -> MemoryRecord:
        """Retrieve a specific memory record with context isolation and HMAC verification."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM memory_records WHERE entry_id = ?",
                (entry_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Memory record '{entry_id}' not found")
            rec = self._row_to_verified_record(
                row,
                requesting_workflow=workflow_id,
                requesting_namespace=namespace,
                requesting_agent=agent_id,
            )
            self._record_audit(
                event_type="READ",
                workflow_id=workflow_id,
                namespace=namespace,
                agent_id=agent_id,
                entry_id=rec.entry_id,
                taint_level=rec.taint_level,
                detail=f"READ key='{rec.key}' v={rec.version}",
            )
            return rec

    def get_latest(
        self,
        *,
        workflow_id: str,
        namespace: str,
        key: str,
        agent_id: str,
        raise_if_missing: bool = True,
    ) -> MemoryRecord | None:
        """Retrieve the latest version of ``key`` in ``(workflow_id, namespace)``."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM memory_records
                WHERE workflow_id = ? AND namespace = ? AND key = ?
                ORDER BY version DESC, created_at_epoch DESC
                LIMIT 1
                """,
                (workflow_id, namespace, key),
            ).fetchone()
            if row is None:
                if raise_if_missing:
                    raise KeyError(f"Memory key '{key}' not found in {workflow_id}/{namespace}")
                return None
            return self._row_to_verified_record(
                row,
                requesting_workflow=workflow_id,
                requesting_namespace=namespace,
                requesting_agent=agent_id,
            )

    def audit_events(self, *, workflow_id: str | None = None) -> list[MemoryAuditEvent]:
        """Return persisted memory audit events, optionally filtered by workflow."""
        with self._lock:
            if workflow_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM memory_audit_events ORDER BY timestamp_epoch ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM memory_audit_events WHERE workflow_id = ? "
                    "ORDER BY timestamp_epoch ASC",
                    (workflow_id,),
                ).fetchall()
            return [
                MemoryAuditEvent(
                    event_id=str(r["event_id"]),
                    event_type=str(r["event_type"]),
                    workflow_id=str(r["workflow_id"]),
                    namespace=r["namespace"],
                    agent_id=str(r["agent_id"]),
                    entry_id=r["entry_id"],
                    taint_level=int(r["taint_level"]) if r["taint_level"] is not None else None,
                    detail=str(r["detail"]),
                    timestamp_epoch=float(r["timestamp_epoch"]),
                )
                for r in rows
            ]
