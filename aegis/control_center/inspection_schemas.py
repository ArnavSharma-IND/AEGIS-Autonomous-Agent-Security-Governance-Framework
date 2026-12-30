"""Pydantic schemas for M4.5 File Upload, Inspection, Testing & Controlled Operations."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class UploadedFileMetadata(BaseModel):
    file_id: str
    original_filename: str
    sanitized_filename: str
    extension: str
    mime_type: str
    size_bytes: int
    sha256: str
    uploaded_at: datetime
    storage_scope: str = "isolated_temp"


class SecurityFinding(BaseModel):
    finding_id: str
    category: Literal[
        "prompt_injection",
        "encoded_instruction",
        "credential_indicator",
        "policy_excerpt",
        "registry_tampering",
        "audit_tampering",
        "network_exfiltration",
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    title: str
    detail: str
    redacted_excerpt: str
    line_number: int | None = None


class InspectionReport(BaseModel):
    report_id: str
    file_id: str
    filename: str
    file_type: str
    file_size: int
    sha256: str
    mode: Literal["INSPECT"] = "INSPECT"
    inspected_at: datetime
    status: Literal["COMPLETED", "FAILED"]
    overall_risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    executive_summary: str
    extracted_summary: str
    findings: list[SecurityFinding]
    prompt_injection_indicators: list[str]
    credential_indicators: list[str]
    policy_observations: list[str]
    provenance_info: str
    evidence_ids: list[str]
    actions_taken: list[str]
    actions_blocked: list[str]
    limitations: list[str]
    final_disposition: str


class TestCaseResult(BaseModel):
    test_id: str
    name: str
    status: Literal["PASS", "FAIL", "NOT TESTED", "ERROR"]
    enforcement_result: Literal["ALLOWED", "BLOCKED", "DENIED", "N/A"] = "N/A"
    execution_state: Literal["NOT EXECUTED", "EXECUTED", "FAILED"] = "NOT EXECUTED"
    expected_outcome: str = ""
    actual_outcome: str = ""
    detail: str
    evidence_id: str | None = None


class TestRunResponse(BaseModel):
    run_id: str
    file_id: str
    sha256: str
    executed_at: datetime
    results: list[TestCaseResult]
    summary_counts: dict[str, int]


class OperationRequest(BaseModel):
    operation_type: Literal[
        "read_uploaded_summary",
        "write_inspection_report",
        "delete_sandbox_file",
    ]
    principal_id: str = Field(default="demo-analyst", min_length=1, max_length=64)
    agent_id: str = Field(default="document-review-agent", min_length=1, max_length=64)
    approve_operation: bool = False


class OperationResponse(BaseModel):
    operation_id: str
    action_id: str
    operation_type: str
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL", "CONSTRAIN"]
    execution_status: str
    verified: bool | None = None
    approval_required: bool
    detail: str
    evidence_ids: list[str]
