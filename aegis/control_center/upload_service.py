"""Isolated temporary storage and lifecycle management for uploaded files."""

from datetime import UTC, datetime
import hashlib
from pathlib import Path
import tempfile
from uuid import uuid4

from aegis.control_center.file_validation import validate_upload
from aegis.control_center.inspection_schemas import UploadedFileMetadata
from aegis.core import ActionEnvelope, ExecutionStatus, FrameworkType, OperationType, ProvenanceRecord, ProvenanceSource, TrustLevel
from aegis.engines.evidence import EvidenceRecorder


class UploadService:
    """Stores untrusted uploads in an isolated temporary directory and records audit events."""

    def __init__(
        self,
        evidence: EvidenceRecorder,
        *,
        upload_root: Path | None = None,
    ) -> None:
        self._evidence = evidence
        self._owns_temp = upload_root is None
        self._root = upload_root or Path(tempfile.mkdtemp(prefix="aegis_uploads_"))
        self._root.mkdir(parents=True, exist_ok=True)
        self._files: dict[str, tuple[UploadedFileMetadata, Path]] = {}

    def store_upload(self, filename: str, mime_type: str | None, data: bytes) -> UploadedFileMetadata:
        safe_name, ext, norm_mime, _ = validate_upload(filename, mime_type, data)
        file_id = f"upl-{uuid4().hex[:12]}"
        sha256 = hashlib.sha256(data).hexdigest()
        dest = self._root / f"{file_id}_{safe_name}"
        dest.write_bytes(data)

        meta = UploadedFileMetadata(
            file_id=file_id,
            original_filename=filename,
            sanitized_filename=safe_name,
            extension=ext,
            mime_type=norm_mime,
            size_bytes=len(data),
            sha256=sha256,
            uploaded_at=datetime.now(UTC),
        )
        self._files[file_id] = (meta, dest)

        env = ActionEnvelope(
            action_id=f"act-{file_id}-upload",
            trace_id=f"upload-{file_id}",
            session_id="file-inspection",
            agent_id="file-upload-gateway",
            principal_id="control-center-admin",
            principal_role="administrator",
            framework=FrameworkType.CUSTOM,
            tool_name="upload_untrusted_file",
            operation=OperationType.WRITE,
            resource=f"upload://{safe_name}",
            arguments={"sha256": sha256, "size_bytes": len(data)},
            provenance=ProvenanceRecord(
                source=ProvenanceSource.USER_INPUT,
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
            ),
        )
        self._evidence.record_requested(env)
        self._evidence.record_decision(
            env,
            None,
            decision_override="ALLOW",
            status=ExecutionStatus.EXECUTED,
        )
        return meta

    def get_file(self, file_id: str) -> tuple[UploadedFileMetadata, Path]:
        if file_id not in self._files:
            raise KeyError(f"Unknown file_id '{file_id}'")
        return self._files[file_id]

    def read_text(self, file_id: str) -> tuple[UploadedFileMetadata, str]:
        meta, path = self.get_file(file_id)
        return meta, path.read_text(encoding="utf-8")

    def delete_file(self, file_id: str) -> bool:
        if file_id not in self._files:
            return False
        _, path = self._files.pop(file_id)
        if path.exists():
            path.unlink()
        return True

    def cleanup_all(self) -> int:
        removed = 0
        for fid in list(self._files.keys()):
            if self.delete_file(fid):
                removed += 1
        return removed
