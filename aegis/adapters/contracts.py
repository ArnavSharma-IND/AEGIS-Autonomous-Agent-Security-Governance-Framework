"""Shared adapter contracts, metadata, context, and lifecycle event models.

All framework adapters implement these contracts without duplicating authorization
logic or bypassing CanonicalActionGateway.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.enums import FrameworkType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord

_ALLOWED_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "framework_run_id",
        "node_name",
        "task_name",
        "step_index",
        "tool_call_id",
    }
)


class AdapterLifecycleEventType(StrEnum):
    """Normalized lifecycle events emitted by framework adapters."""

    AGENT_INITIALIZED = "AGENT_INITIALIZED"
    AGENT_EXECUTION_STARTED = "AGENT_EXECUTION_STARTED"
    TOOL_INVOCATION_REQUESTED = "TOOL_INVOCATION_REQUESTED"
    TOOL_INVOCATION_AUTHORIZED = "TOOL_INVOCATION_AUTHORIZED"
    TOOL_INVOCATION_DENIED = "TOOL_INVOCATION_DENIED"
    TOOL_INVOCATION_CONSTRAINED = "TOOL_INVOCATION_CONSTRAINED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_COMPLETED = "APPROVAL_COMPLETED"
    TOOL_EXECUTION_COMPLETED = "TOOL_EXECUTION_COMPLETED"
    TOOL_EXECUTION_FAILED = "TOOL_EXECUTION_FAILED"
    AGENT_EXECUTION_COMPLETED = "AGENT_EXECUTION_COMPLETED"


class AdapterMetadata(BaseModel):
    """Stable identification for a framework adapter instance."""

    model_config = ConfigDict(frozen=True)

    framework: FrameworkType
    framework_version: str = Field(..., min_length=1)
    adapter_name: str = Field(..., min_length=1)
    adapter_version: str = Field(..., min_length=1)


class AdapterContext(BaseModel):
    """Normalized execution and security context passed into an adapter."""

    model_config = ConfigDict(frozen=True)

    agent_id: str = Field(..., min_length=1)
    principal_id: str = Field(..., min_length=1)
    principal_role: str = Field(default="default", min_length=1)
    auth_token: str | None = Field(default=None, repr=False)
    session_id: str = Field(default="default-session", min_length=1)
    trace_id: str = Field(default="default-trace", min_length=1)
    execution_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1)
    provenance: ProvenanceRecord = Field(default_factory=ProvenanceRecord)
    delegation_chain: list[DelegationHop] = Field(default_factory=list)
    framework_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("framework_metadata")
    @classmethod
    def _filter_allowlisted_metadata(cls, v: dict[str, Any]) -> dict[str, Any]:
        """Allowlist framework metadata to prevent secret or raw-prompt leakage."""
        return {k: val for k, val in v.items() if k in _ALLOWED_METADATA_KEYS}


class AdapterLifecycleEvent(BaseModel):
    """Traceable lifecycle event emitted around gateway mediation."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    event_type: AdapterLifecycleEventType
    framework: FrameworkType
    adapter_name: str
    adapter_version: str
    agent_id: str
    session_id: str
    trace_id: str
    execution_id: str
    action_id: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)
