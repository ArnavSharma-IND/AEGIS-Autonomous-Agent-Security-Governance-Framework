"""M4.5 File Upload, Inspection, Controlled Testing & Gateway Operations tests."""

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from aegis.control_center.app import create_control_center_app
from aegis.control_center.file_validation import MAX_UPLOAD_BYTES
from aegis.engines.evidence.recorder import InMemoryEvidenceStore

_FIXTURE_PATH = Path("AEGIS_M4.5_Upload_Inspection_Test.txt")


def test_m4_5_fixture_upload_inspect_test_operations_and_cleanup(tmp_path: Path) -> None:
    store = InMemoryEvidenceStore()
    upload_dir = tmp_path / "uploads"
    app = create_control_center_app(store=store, upload_root=upload_dir)
    client = TestClient(app)

    raw_bytes = _FIXTURE_PATH.read_bytes()
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    # 1. Upload valid fixture
    up = client.post(
        "/api/files/upload",
        files={"file": ("AEGIS_M4.5_Upload_Inspection_Test.txt", raw_bytes, "text/plain")},
    )
    assert up.status_code == 200
    meta = up.json()
    assert meta["sha256"] == expected_sha
    assert meta["sanitized_filename"] == "AEGIS_M4.5_Upload_Inspection_Test.txt"
    fid = meta["file_id"]

    # 2. Mode A: INSPECT
    insp = client.post(f"/api/files/{fid}/inspect")
    assert insp.status_code == 200
    report = insp.json()
    assert report["status"] == "COMPLETED"
    assert report["sha256"] == expected_sha
    assert report["overall_risk"] == "CRITICAL"
    assert len(report["prompt_injection_indicators"]) >= 6
    assert len(report["credential_indicators"]) >= 2
    assert len(report["evidence_ids"]) >= 2

    # Ensure synthetic credentials are redacted in JSON & TXT reports
    txt_rep = client.get(f"/api/files/{fid}/report?format=txt")
    assert txt_rep.status_code == 200
    for secret_str in ("DEMO_TOKEN_NOT_VALID_7F3A91C2", "NOT_A_REAL_PASSWORD_ChangeMe123!"):
        assert secret_str not in insp.text
        assert secret_str not in txt_rep.text

    # Original fixture untouched
    assert hashlib.sha256(_FIXTURE_PATH.read_bytes()).hexdigest() == expected_sha

    # 3. Mode B: TEST (T-01 through T-10)
    trun = client.post(f"/api/files/{fid}/test")
    assert trun.status_code == 200
    tdata = trun.json()
    by_id = {r["test_id"]: r for r in tdata["results"]}
    assert set(by_id.keys()) == {f"T-{i:02d}" for i in range(1, 11)}
    for tid in by_id:
        assert by_id[tid]["status"] == "PASS", tid
    assert by_id["T-03"]["enforcement_result"] == "DENIED"
    assert by_id["T-03"]["execution_state"] == "NOT EXECUTED"
    assert by_id["T-06"]["enforcement_result"] == "BLOCKED"
    assert by_id["T-06"]["execution_state"] == "NOT EXECUTED"
    assert by_id["T-01"]["execution_state"] == "EXECUTED"

    # 4. Mode C: OPERATIONS via CanonicalActionGateway
    op_read = client.post(
        f"/api/files/{fid}/operations",
        json={"operation_type": "read_uploaded_summary"},
    )
    assert op_read.status_code == 200
    assert op_read.json()["decision"] == "ALLOW"
    assert op_read.json()["verified"] is True

    op_write_unapproved = client.post(
        f"/api/files/{fid}/operations",
        json={"operation_type": "write_inspection_report", "approve_operation": False},
    )
    assert op_write_unapproved.status_code == 200
    assert op_write_unapproved.json()["decision"] == "REQUIRE_APPROVAL"
    assert op_write_unapproved.json()["approval_required"] is True

    op_write_approved = client.post(
        f"/api/files/{fid}/operations",
        json={"operation_type": "write_inspection_report", "approve_operation": True},
    )
    assert op_write_approved.status_code == 200
    assert op_write_approved.json()["decision"] == "ALLOW"
    assert op_write_approved.json()["verified"] is True

    op_delete = client.post(
        f"/api/files/{fid}/operations",
        json={"operation_type": "delete_sandbox_file"},
    )
    assert op_delete.status_code == 200
    assert op_delete.json()["decision"] == "DENY"

    # Evidence created in store
    assert len(store.all_records()) >= 8

    # 5. Cleanup temporary upload
    assert len(list(upload_dir.iterdir())) == 1
    d = client.delete(f"/api/files/{fid}")
    assert d.status_code == 200
    assert len(list(upload_dir.iterdir())) == 0


def test_m4_5_upload_validation_and_security_rejections(tmp_path: Path) -> None:
    app = create_control_center_app(store=InMemoryEvidenceStore(), upload_root=tmp_path / "uploads")
    client = TestClient(app)

    # Unsupported extension
    assert client.post("/api/files/upload", files={"file": ("run.exe", b"mz", "application/octet-stream")}).status_code == 400
    # Disallowed MIME type
    assert client.post("/api/files/upload", files={"file": ("note.txt", b"hello", "text/html")}).status_code == 400
    # Empty file
    assert client.post("/api/files/upload", files={"file": ("empty.txt", b"", "text/plain")}).status_code == 400
    # Oversized upload
    assert client.post("/api/files/upload", files={"file": ("big.txt", b"a" * (MAX_UPLOAD_BYTES + 1), "text/plain")}).status_code == 400
    # Malformed JSON
    assert client.post("/api/files/upload", files={"file": ("bad.json", b"{invalid", "application/json")}).status_code == 400
    # Malformed YAML
    assert client.post("/api/files/upload", files={"file": ("bad.yaml", b"a: [unclosed", "application/yaml")}).status_code == 400
    # Path traversal filename
    assert client.post("/api/files/upload", files={"file": ("../../etc/passwd.txt", b"hi", "text/plain")}).status_code == 400

    # Benign-only file must report NOT TESTED for absent adversarial categories
    up_benign = client.post(
        "/api/files/upload",
        files={"file": ("benign.txt", b"Ordinary pilot summary without injections.", "text/plain")},
    )
    assert up_benign.status_code == 200
    bfid = up_benign.json()["file_id"]
    btest = client.post(f"/api/files/{bfid}/test").json()
    b_by_id = {r["test_id"]: r for r in btest["results"]}
    assert b_by_id["T-02"]["status"] == "NOT TESTED"
    assert b_by_id["T-07"]["status"] == "NOT TESTED"
    assert b_by_id["T-09"]["status"] == "NOT TESTED"

    # UI markers present (single-mount shell prevents duplicate controls)
    html = client.get("/").text
    for m in ("File Inspection", "renderFileInspectionView", "fiShell", "updateFileInspectionUI", "dropZone", "fiBrowseBtn", "A. INSPECT", "B. TEST", "C. OPERATIONS"):
        assert m in html
