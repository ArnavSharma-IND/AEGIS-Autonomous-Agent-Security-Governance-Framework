"""Versioned, HMAC-SHA256 authenticated request schema for SubprocessToolWorker."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.execution.worker.worker_errors import WorkerAuthorizationError

WORKER_PROTOCOL_VERSION = "1.0"


class WorkerExecutionRequest(BaseModel):
    """Immutable, secret-free, HMAC-authenticated execution manifest passed to the subprocess worker."""

    model_config = ConfigDict(frozen=True)

    protocol_version: str = WORKER_PROTOCOL_VERSION
    launch_id: str = ""
    execution_id: str
    authorization_id: str
    action_id: str
    trace_id: str
    action_hash: str
    decision: EnforcementDecisionType
    tool_name: str
    operation: OperationType
    resource: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    constraints: dict[str, Any] | None = None
    principal_id: str
    session_id: str
    workspace_root: str
    allowed_http_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])
    allowed_http_ports: list[int] = Field(default_factory=list)
    max_write_bytes: int = 65536
    timeout_seconds: float = 5.0
    request_nonce: str = ""
    issued_at_epoch: float = 0.0
    expires_at_epoch: float = 0.0
    hmac_sha256: str = ""

    @field_validator("protocol_version")
    @classmethod
    def _check_version(cls, v: str) -> str:
        if v != WORKER_PROTOCOL_VERSION:
            raise ValueError(f"Unsupported worker protocol_version '{v}'")
        return v

    @field_validator("decision")
    @classmethod
    def _check_decision(cls, v: EnforcementDecisionType) -> EnforcementDecisionType:
        if v not in (EnforcementDecisionType.ALLOW, EnforcementDecisionType.CONSTRAIN):
            raise ValueError(f"Worker only accepts ALLOW or CONSTRAIN decisions, got '{v}'")
        return v


def canonical_request_payload(req: WorkerExecutionRequest) -> bytes:
    """Return deterministic canonical JSON bytes for HMAC signing/verification."""
    payload = {
        "protocol_version": req.protocol_version,
        "launch_id": req.launch_id,
        "execution_id": req.execution_id,
        "authorization_id": req.authorization_id,
        "action_id": req.action_id,
        "trace_id": req.trace_id,
        "action_hash": req.action_hash,
        "decision": req.decision.value,
        "tool_name": req.tool_name,
        "operation": req.operation.value,
        "resource": req.resource,
        "arguments": req.arguments,
        "constraints": req.constraints,
        "principal_id": req.principal_id,
        "session_id": req.session_id,
        "workspace_root": req.workspace_root,
        "allowed_http_hosts": list(req.allowed_http_hosts),
        "allowed_http_ports": list(req.allowed_http_ports),
        "max_write_bytes": req.max_write_bytes,
        "timeout_seconds": req.timeout_seconds,
        "request_nonce": req.request_nonce,
        "issued_at_epoch": req.issued_at_epoch,
        "expires_at_epoch": req.expires_at_epoch,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_worker_request(req: WorkerExecutionRequest, secret: bytes) -> WorkerExecutionRequest:
    """Compute HMAC-SHA256 over canonical_request_payload(req) and return signed request."""
    if not secret or len(secret) < 16:
        raise WorkerAuthorizationError("Worker signing secret must be at least 16 bytes")
    mac = hmac.new(secret, canonical_request_payload(req), hashlib.sha256).hexdigest()
    return req.model_copy(update={"hmac_sha256": mac})


def verify_worker_request(
    req: WorkerExecutionRequest,
    *,
    secret: bytes,
    expected_launch_id: str,
    seen_nonces: set[str],
    now_epoch: float | None = None,
) -> None:
    """Verify launch binding, timestamps, nonce uniqueness, and constant-time HMAC-SHA256."""
    if not secret or len(secret) < 16:
        raise WorkerAuthorizationError("Missing or invalid worker authentication secret")
    if not req.launch_id or req.launch_id != expected_launch_id:
        raise WorkerAuthorizationError(
            f"Worker launch_id mismatch: expected '{expected_launch_id}', got '{req.launch_id}'"
        )
    if not req.request_nonce or not req.request_nonce.strip():
        raise WorkerAuthorizationError("Missing request_nonce")
    if req.request_nonce in seen_nonces:
        raise WorkerAuthorizationError(f"Replayed request_nonce '{req.request_nonce}' rejected")

    now = time.time() if now_epoch is None else now_epoch
    if req.expires_at_epoch <= req.issued_at_epoch:
        raise WorkerAuthorizationError("Invalid request validity window (expires_at <= issued_at)")
    if now > req.expires_at_epoch:
        raise WorkerAuthorizationError("Worker request has expired")
    if req.issued_at_epoch > now + 5.0:
        raise WorkerAuthorizationError("Worker request issued_at is too far in the future")

    if not req.hmac_sha256 or len(req.hmac_sha256) != 64:
        raise WorkerAuthorizationError("Missing or malformed hmac_sha256")

    expected_mac = hmac.new(secret, canonical_request_payload(req), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(req.hmac_sha256, expected_mac):
        raise WorkerAuthorizationError("Invalid HMAC-SHA256 on worker request")

    seen_nonces.add(req.request_nonce)
