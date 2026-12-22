"""Append-only SQLite repository implementing EvidenceStore."""

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from aegis.engines.evidence.models import EvidenceRecord, EvidenceStage
from aegis.storage.database import create_sqlite_connection


class SQLiteEvidenceRepository:
    """Append-only SQLite-backed evidence store."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._conn = create_sqlite_connection(db_path)
        self._lock = threading.Lock()

    def append(self, record: EvidenceRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO evidence_records (
                    event_id, stage, trace_id, action_id, principal_id,
                    authenticated_principal_json, agent_id, framework, tool_name,
                    requested_arguments_json, authorized_arguments_json,
                    provenance_summary_json, delegation_chain_json,
                    policy_result_json, risk_result_json, enforcement_decision,
                    approval_ref, execution_status, verification_status,
                    timestamp, result_ref
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.event_id,
                    record.stage.value,
                    record.trace_id,
                    record.action_id,
                    record.principal_id,
                    (
                        json.dumps(record.authenticated_principal, sort_keys=True)
                        if record.authenticated_principal is not None
                        else None
                    ),
                    record.agent_id,
                    record.framework,
                    record.tool_name,
                    json.dumps(record.requested_arguments, sort_keys=True),
                    (
                        json.dumps(record.authorized_arguments, sort_keys=True)
                        if record.authorized_arguments is not None
                        else None
                    ),
                    (
                        json.dumps(record.provenance_summary, sort_keys=True)
                        if record.provenance_summary is not None
                        else None
                    ),
                    (
                        json.dumps(record.delegation_chain, sort_keys=True)
                        if record.delegation_chain is not None
                        else None
                    ),
                    (
                        json.dumps(record.policy_result, sort_keys=True)
                        if record.policy_result is not None
                        else None
                    ),
                    (
                        json.dumps(record.risk_result, sort_keys=True)
                        if record.risk_result is not None
                        else None
                    ),
                    record.enforcement_decision,
                    record.approval_ref,
                    record.execution_status,
                    (1 if record.verification_status else 0)
                    if record.verification_status is not None
                    else None,
                    record.timestamp.isoformat(),
                    record.result_ref,
                ),
            )
            self._conn.commit()

    def list_by_action(self, action_id: str) -> list[EvidenceRecord]:
        with self._lock:
            cursor = self._conn.execute(
                "SELECT * FROM evidence_records WHERE action_id = ? ORDER BY seq ASC",
                (action_id,),
            )
            rows = cursor.fetchall()
        return [self._row_to_record(row) for row in rows]

    def list_by_trace(self, trace_id: str) -> list[EvidenceRecord]:
        with self._lock:
            cursor = self._conn.execute(
                "SELECT * FROM evidence_records WHERE trace_id = ? ORDER BY seq ASC",
                (trace_id,),
            )
            rows = cursor.fetchall()
        return [self._row_to_record(row) for row in rows]

    def list_recent(self, limit: int = 500) -> list[EvidenceRecord]:
        """Return up to ``limit`` most recent evidence records in chronological order."""
        with self._lock:
            cursor = self._conn.execute(
                "SELECT * FROM evidence_records ORDER BY seq DESC LIMIT ?",
                (limit,),
            )
            rows = cursor.fetchall()
        return [self._row_to_record(row) for row in reversed(rows)]

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> EvidenceRecord:
        ver_raw = row["verification_status"]
        return EvidenceRecord(
            event_id=row["event_id"],
            stage=EvidenceStage(row["stage"]),
            trace_id=row["trace_id"],
            action_id=row["action_id"],
            principal_id=row["principal_id"],
            authenticated_principal=(
                json.loads(row["authenticated_principal_json"])
                if row["authenticated_principal_json"] is not None
                else None
            ),
            agent_id=row["agent_id"],
            framework=row["framework"],
            tool_name=row["tool_name"],
            requested_arguments=json.loads(row["requested_arguments_json"]),
            authorized_arguments=(
                json.loads(row["authorized_arguments_json"])
                if row["authorized_arguments_json"] is not None
                else None
            ),
            provenance_summary=(
                json.loads(row["provenance_summary_json"])
                if row["provenance_summary_json"] is not None
                else None
            ),
            delegation_chain=(
                json.loads(row["delegation_chain_json"])
                if row["delegation_chain_json"] is not None
                else None
            ),
            policy_result=(
                json.loads(row["policy_result_json"])
                if row["policy_result_json"] is not None
                else None
            ),
            risk_result=(
                json.loads(row["risk_result_json"])
                if row["risk_result_json"] is not None
                else None
            ),
            enforcement_decision=row["enforcement_decision"],
            approval_ref=row["approval_ref"],
            execution_status=row["execution_status"],
            verification_status=(bool(ver_raw) if ver_raw is not None else None),
            timestamp=datetime.fromisoformat(row["timestamp"]),
            result_ref=row["result_ref"],
        )
