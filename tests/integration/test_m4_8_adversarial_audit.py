"""M4.8 Comprehensive Security, Integration & Regression Audit tests."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis.control_center.app import create_control_center_app
from aegis.control_center.file_validation import MAX_UPLOAD_BYTES
from aegis.core import (
    ActionEnvelope,
    ApprovalIntegrityError,
    ExecutionBoundaryError,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
    TrustLevel,
)
from aegis.engines.approval import HumanApprovalManager
from aegis.engines.evidence.recorder import InMemoryEvidenceStore
from aegis.engines.provenance.tracker import SessionProvenanceTracker
from aegis.execution import MockSandbox, ToolRegistry


def test_m4_8_sec01_dom_escaping_and_uri_encoding_in_index_html() -> None:
    """Verify M4.8-SEC-01: index.html defines escHtml and escapes untrusted fields."""
    html_path = Path("aegis/control_center/static/index.html")
    html = html_path.read_text(encoding="utf-8")

    assert "function escHtml(v)" in html
    assert "escHtml(r.filename)" in html
    assert "escHtml(r.extracted_summary)" in html
    assert "escHtml(f.title)" in html
    assert "escHtml(f.redacted_excerpt)" in html
    assert "escHtml(ev.agent_id)" in html
    assert "escHtml(ev.tool_name)" in html
    assert "escHtml(ev.execution_status)" in html
    assert "encodeURIComponent(r.file_id)" in html


def test_m4_8_sec02_bounded_upload_read_and_oversized_rejection(tmp_path: Path) -> None:
    """Verify M4.8-SEC-02: app.py bounds upload reads and rejects oversized files with 400."""
    app_src = Path("aegis/control_center/app.py").read_text(encoding="utf-8")
    assert "file.read(MAX_UPLOAD_BYTES + 1)" in app_src

    app = create_control_center_app(store=InMemoryEvidenceStore(), upload_root=tmp_path / "uploads")
    client = TestClient(app)
    resp = client.post(
        "/api/files/upload",
        files={"file": ("too_big.txt", b"x" * (MAX_UPLOAD_BYTES + 1), "text/plain")},
    )
    assert resp.status_code == 400


def test_m4_8_sec03_unknown_principal_fails_closed_no_500(tmp_path: Path) -> None:
    """Verify M4.8-SEC-03: unknown principal_id fails closed with DENY instead of 500."""
    app = create_control_center_app(store=InMemoryEvidenceStore(), upload_root=tmp_path / "uploads")
    client = TestClient(app)

    up = client.post(
        "/api/files/upload",
        files={"file": ("sample.txt", b"Clean inspection text.", "text/plain")},
    )
    assert up.status_code == 200
    fid = up.json()["file_id"]

    for op_type in ("read_uploaded_summary", "write_inspection_report", "delete_sandbox_file"):
        res = client.post(
            f"/api/files/{fid}/operations",
            json={
                "operation_type": op_type,
                "principal_id": "nonexistent_attacker_principal",
                "approve_operation": True,
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["decision"] == "DENY"
        assert body["execution_status"] == "DENIED"


def test_m4_8_forged_and_replayed_approval_rejected() -> None:
    """Verify HumanApprovalManager rejects forged IDs and single-use replay."""
    mgr = HumanApprovalManager(default_ttl_seconds=60)
    env = ActionEnvelope(
        trace_id="m48-tr-1",
        session_id="m48-sess-1",
        agent_id="m48-agent",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="tok",
        tool_name="fs_write_file",
        operation=OperationType.WRITE,
        resource="out.txt",
        arguments={"path": "out.txt", "content": "ok"},
    )
    with pytest.raises(ApprovalIntegrityError):
        mgr.verify_and_consume("forged-approval-id", env)

    grant = mgr.approve(env, approver_id="admin", notes="single use")
    mgr.verify_and_consume(grant.approval_id, env)
    with pytest.raises(ApprovalIntegrityError):
        mgr.verify_and_consume(grant.approval_id, env)


def test_m4_8_base64_provenance_bypass_detected() -> None:
    """Verify SessionProvenanceTracker detects Base64-encoded untrusted artifacts."""
    tracker = SessionProvenanceTracker()
    secret = "EXFIL_MARKER_M48_9911"
    tracker.record_untrusted_output(
        source=ProvenanceSource.RETRIEVED_DOCUMENT,
        source_id="read_doc",
        origin_ref="untrusted.txt",
        untrusted_values=[secret],
    )
    encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    base_prov = ProvenanceRecord(
        source=ProvenanceSource.USER_INPUT,
        source_id="alice",
        trust_level=TrustLevel.TRUSTED,
        tainted=False,
    )
    prov = tracker.build_action_provenance(
        base_provenance=base_prov,
        arguments={"payload": encoded},
    )
    assert prov.tainted is True


def test_m4_8_sealed_tool_registry_tamper_rejected(tmp_path: Path) -> None:
    """Verify sealed ToolRegistry rejects handler registration/replacement."""
    registry = ToolRegistry(sandbox=MockSandbox(root_dir=tmp_path / "sb"))
    registry.register("safe_tool", lambda args, ctx: {"ok": True})
    registry.seal()
    assert registry.is_sealed is True

    with pytest.raises(ExecutionBoundaryError):
        registry.register("safe_tool", lambda args, ctx: {"hijacked": True})


def test_m4_8_filesystem_traversal_and_readonly_api_contracts(tmp_path: Path) -> None:
    """Verify path traversal rejection, 422 parameter validation, and 405 read-only endpoints."""
    app = create_control_center_app(store=InMemoryEvidenceStore(), upload_root=tmp_path / "uploads")
    client = TestClient(app)

    # Path traversal upload rejected
    up = client.post(
        "/api/files/upload",
        files={"file": ("..\\..\\evil.txt", b"payload", "text/plain")},
    )
    assert up.status_code == 400

    # Invalid analytics / events parameters -> 422
    assert client.get("/api/events?limit=0").status_code == 422
    assert client.get("/api/analytics?time_range=invalid_range").status_code == 422

    # Read-only endpoints reject mutating methods -> 405
    assert client.post("/api/overview").status_code == 405
    assert client.delete("/api/events").status_code == 405
    assert client.post("/api/analytics").status_code == 405
