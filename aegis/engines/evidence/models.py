"""Structured evidence and audit record models for AEGIS."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class EvidenceStage(StrEnum):
    """Distinct lifecycle stages recorded in the append-only evidence log."""

    REQUESTED = "REQUESTED"
    DECISION = "DECISION"
    EXECUTED = "EXECUTED"
    RESULT = "RESULT"


class EvidenceRecord(BaseModel):
    """Structured audit record for a single action lifecycle event."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    stage: EvidenceStage
    trace_id: str
    action_id: str
    principal_id: str
    authenticated_principal: dict[str, Any] | None = None
    agent_id: str
    framework: str
    tool_name: str
    requested_arguments: dict[str, Any] = Field(default_factory=dict)
    authorized_arguments: dict[str, Any] | None = None
    provenance_summary: dict[str, Any] | None = None
    delegation_chain: list[dict[str, Any]] | None = None
    policy_result: dict[str, Any] | None = None
    risk_result: dict[str, Any] | None = None
    enforcement_decision: str | None = None
    approval_ref: str | None = None
    execution_status: str
    verification_status: bool | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    result_ref: str | None = None
