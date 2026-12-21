"""Canonical action lifecycle models for AEGIS.

Explicitly separates:
1. ActionEnvelope (Requested action)
2. AuthorizedAction (Policy-evaluated & authorized action)
3. ExecutedAction (Actual invocation at the execution boundary)
4. ExecutionResult (Observed outcome and verification status)
"""

import copy
import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis.core.enums import (
    EnforcementDecisionType,
    ExecutionStatus,
    FrameworkType,
    OperationType,
)
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord

_TOOL_NAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$")


def _new_uuid() -> str:
    return str(uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _require_tz_aware(value: datetime, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value


def _ensure_json_serializable(value: Any) -> Any:
    try:
        json.dumps(value, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"arguments must be strictly JSON-serializable: {exc}") from exc
    return value


class ActionEnvelope(BaseModel):
    """Framework-independent canonical representation of a requested agent action."""

    model_config = ConfigDict(frozen=True)

    action_id: str = Field(default_factory=_new_uuid, description="Unique action identifier.")
    trace_id: str = Field(..., description="End-to-end trace identifier.")
    session_id: str = Field(..., description="Session identifier.")
    agent_id: str = Field(..., description="Identifier of the requesting agent.")
    principal_id: str = Field(..., description="Claimed identifier of the authorizing principal.")
    principal_role: str = Field(default="default", description="Claimed role assigned to the principal.")
    auth_token: str | None = Field(
        default=None,
        repr=False,
        description="Caller-supplied authentication credential (verified by gateway).",
    )
    framework: FrameworkType = Field(
        default=FrameworkType.CUSTOM,
        description="Originating agent framework.",
    )
    tool_name: str = Field(..., description="Canonical tool identifier.")
    operation: OperationType = Field(..., description="Normalized operation type.")
    resource: str | None = Field(default=None, description="Target resource URI, path, or identifier.")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Normalized tool arguments.")
    requested_at: datetime = Field(default_factory=_utc_now, description="UTC request timestamp.")
    provenance: ProvenanceRecord = Field(
        default_factory=ProvenanceRecord,
        description="Provenance and trust metadata.",
    )
    delegation_chain: list[DelegationHop] = Field(
        default_factory=list,
        description="Ordered delegation chain from root delegator to requesting agent.",
    )

    @field_validator("action_id", "trace_id", "session_id", "agent_id", "principal_id", "principal_role")
    @classmethod
    def _validate_non_empty_strings(cls, v: str, info: Any) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must be non-empty")
        return stripped

    @field_validator("tool_name")
    @classmethod
    def _validate_tool_name(cls, v: str) -> str:
        if not _TOOL_NAME_PATTERN.match(v):
            raise ValueError(
                "tool_name must start with a letter and contain only [a-zA-Z0-9_.-] (max 64 chars)"
            )
        return v

    @field_validator("arguments")
    @classmethod
    def _validate_arguments(cls, v: dict[str, Any]) -> dict[str, Any]:
        _ensure_json_serializable(v)
        return copy.deepcopy(v)

    @field_validator("requested_at")
    @classmethod
    def _validate_requested_at(cls, v: datetime) -> datetime:
        return _require_tz_aware(v, "requested_at")

    @model_validator(mode="after")
    def _validate_delegation_chain(self) -> "ActionEnvelope":
        chain = self.delegation_chain
        if not chain:
            return self
        for idx, hop in enumerate(chain):
            if hop.delegator_id == hop.delegatee_id:
                raise ValueError("Self-delegation hop is not permitted")
            if idx > 0 and chain[idx - 1].delegatee_id != hop.delegator_id:
                raise ValueError("delegation_chain hops must be contiguous")
        if chain[-1].delegatee_id != self.agent_id:
            raise ValueError("Final delegation_chain hop must terminate at agent_id")
        return self

    def canonical_hash(self) -> str:
        """Compute a deterministic SHA-256 digest binding identity, session, tool, resource, args, provenance, and delegation."""
        prov_data = self.provenance.model_dump(mode="json", exclude={"timestamp"})
        payload = {
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "operation": self.operation.value,
            "resource": self.resource,
            "arguments": self.arguments,
            "provenance": prov_data,
            "delegation_chain": [h.model_dump(mode="json") for h in self.delegation_chain],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PolicyConstraint(BaseModel):
    """Explicit execution bounds attached to a CONSTRAIN decision."""

    model_config = ConfigDict(frozen=True)

    max_records: int | None = Field(default=None, ge=1)
    allowed_fields: list[str] | None = None
    read_only: bool = False
    path_prefix: str | None = None
    custom_bounds: dict[str, Any] = Field(default_factory=dict)


class AuthorizedAction(BaseModel):
    """Explicit representation of an action authorized by the AEGIS gateway."""

    model_config = ConfigDict(frozen=True)

    authorization_id: str = Field(default_factory=_new_uuid)
    action_id: str
    trace_id: str
    action_hash: str
    decision: EnforcementDecisionType
    approved_tool_name: str
    approved_operation: OperationType
    approved_resource: str | None = None
    approved_arguments: dict[str, Any] = Field(default_factory=dict)
    constraints: PolicyConstraint | None = None
    policy_id: str
    reason: str
    approval_id: str | None = None
    authorized_at: datetime = Field(default_factory=_utc_now)

    @field_validator("decision")
    @classmethod
    def _validate_decision_allows_execution(
        cls, v: EnforcementDecisionType
    ) -> EnforcementDecisionType:
        if v not in (EnforcementDecisionType.ALLOW, EnforcementDecisionType.CONSTRAIN):
            raise ValueError("AuthorizedAction can only be created for ALLOW or CONSTRAIN decisions")
        return v

    @field_validator("authorized_at")
    @classmethod
    def _validate_authorized_at(cls, v: datetime) -> datetime:
        return _require_tz_aware(v, "authorized_at")


class ExecutedAction(BaseModel):
    """Record of the actual tool invocation dispatched at the execution boundary."""

    model_config = ConfigDict(frozen=True)

    execution_id: str = Field(default_factory=_new_uuid)
    authorization_id: str
    action_id: str
    trace_id: str
    tool_name: str
    executed_arguments: dict[str, Any] = Field(default_factory=dict)
    executed_at: datetime = Field(default_factory=_utc_now)

    @field_validator("executed_at")
    @classmethod
    def _validate_executed_at(cls, v: datetime) -> datetime:
        return _require_tz_aware(v, "executed_at")


class ExecutionResult(BaseModel):
    """Observed result and post-execution verification outcome."""

    model_config = ConfigDict(frozen=True)

    result_id: str = Field(default_factory=_new_uuid)
    execution_id: str
    authorization_id: str
    action_id: str
    trace_id: str
    status: ExecutionStatus
    output: Any = None
    error: str | None = None
    verified: bool = False
    verification_notes: str | None = None
    completed_at: datetime = Field(default_factory=_utc_now)

    @field_validator("completed_at")
    @classmethod
    def _validate_completed_at(cls, v: datetime) -> datetime:
        return _require_tz_aware(v, "completed_at")
