"""Identity and delegation chain models for AEGIS."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.enums import FrameworkType


def _require_non_empty(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must be a non-empty string")
    return stripped


class PrincipalIdentity(BaseModel):
    """Human or service principal on whose behalf an agent acts."""

    model_config = ConfigDict(frozen=True)

    principal_id: str
    role: str = "default"
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("principal_id", "role")
    @classmethod
    def _validate_non_empty(cls, v: str, info: Any) -> str:
        return _require_non_empty(v, info.field_name)


class AgentIdentity(BaseModel):
    """Autonomous agent identity metadata."""

    model_config = ConfigDict(frozen=True)

    agent_id: str
    framework: FrameworkType = FrameworkType.CUSTOM
    version: str | None = None

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, v: str) -> str:
        return _require_non_empty(v, "agent_id")


class DelegationStatus(StrEnum):
    """Lifecycle status of a delegation grant."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class DelegationHop(BaseModel):
    """Single hop in an agent-to-agent delegation chain."""

    model_config = ConfigDict(frozen=True)

    delegation_id: str = Field(default_factory=lambda: str(uuid4()))
    delegator_id: str
    delegatee_id: str
    parent_principal_id: str | None = None
    child_principal_id: str | None = None
    granted_scope: list[str] = Field(default_factory=list)
    resource_scope: list[str] = Field(default_factory=list)
    session_id: str | None = None
    depth: int = Field(default=1, ge=1)
    allow_redelegation: bool = True
    attenuated: bool = True
    status: DelegationStatus = DelegationStatus.ACTIVE
    issued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None

    @field_validator("delegator_id", "delegatee_id")
    @classmethod
    def _validate_ids(cls, v: str, info: Any) -> str:
        return _require_non_empty(v, info.field_name)

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _validate_tz_aware(cls, v: datetime | None) -> datetime | None:
        if v is not None and (v.tzinfo is None or v.utcoffset() is None):
            raise ValueError("delegation timestamps must be timezone-aware")
        return v
