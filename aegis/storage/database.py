"""SQLite database initialization and safe migration for AEGIS evidence storage.

Note: A standard SQLite table provides structured forensic traceability for
development and controlled experiments; it is NOT cryptographically tamper-proof
against a privileged host attacker.
"""

import sqlite3
from pathlib import Path

_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("authenticated_principal_json", "TEXT"),
    ("provenance_summary_json", "TEXT"),
    ("delegation_chain_json", "TEXT"),
    ("approval_ref", "TEXT"),
    ("verification_status", "INTEGER"),
)


def create_sqlite_connection(db_path: str | Path) -> sqlite3.Connection:
    """Create a SQLite connection, ensure schema exists, and apply safe column migrations."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence_records (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            stage TEXT NOT NULL,
            trace_id TEXT NOT NULL,
            action_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            authenticated_principal_json TEXT,
            agent_id TEXT NOT NULL,
            framework TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            requested_arguments_json TEXT NOT NULL,
            authorized_arguments_json TEXT,
            provenance_summary_json TEXT,
            delegation_chain_json TEXT,
            policy_result_json TEXT,
            risk_result_json TEXT,
            enforcement_decision TEXT,
            approval_ref TEXT,
            execution_status TEXT NOT NULL,
            verification_status INTEGER,
            timestamp TEXT NOT NULL,
            result_ref TEXT
        )
        """
    )

    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(evidence_records)").fetchall()
    }
    for col_name, col_type in _MIGRATION_COLUMNS:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE evidence_records ADD COLUMN {col_name} {col_type}")

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_evidence_action_id ON evidence_records (action_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_evidence_trace_id ON evidence_records (trace_id)"
    )
    conn.commit()
    return conn
