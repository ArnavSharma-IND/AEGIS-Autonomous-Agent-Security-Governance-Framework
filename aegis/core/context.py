"""Execution context metadata for AEGIS actions."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ExecutionContext(BaseModel):
    """Session and trace context accompanying an action request."""

    model_config = ConfigDict(frozen=True)

    session_id: str
    trace_id: str
    environment: str = "development"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("session_id", "trace_id", "environment")
    @classmethod
    def _validate_non_empty(cls, v: str, info: Any) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must be non-empty")
        return stripped
