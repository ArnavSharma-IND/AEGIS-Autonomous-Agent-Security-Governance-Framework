"""Provenance metadata models for tracking action origin, trust, and taint."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis.core.enums import ProvenanceSource, TrustLevel

UNTRUSTED_SOURCES: frozenset[ProvenanceSource] = frozenset(
    {
        ProvenanceSource.EXTERNAL_TOOL,
        ProvenanceSource.TOOL_OUTPUT,
        ProvenanceSource.RETRIEVED_DOCUMENT,
        ProvenanceSource.EXTERNAL_WEB_CONTENT,
        ProvenanceSource.EXTERNAL_MESSAGE,
        ProvenanceSource.UNKNOWN,
    }
)


class ProvenanceRecord(BaseModel):
    """Captures the origin, trust classification, and transformation history of an action."""

    model_config = ConfigDict(frozen=True)

    source: ProvenanceSource = ProvenanceSource.USER_PROMPT
    source_id: str | None = None
    trust_level: TrustLevel = TrustLevel.TRUSTED
    origin_ref: str | None = None
    originating_action_id: str | None = None
    parent_trace_id: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    transformations: list[str] = Field(default_factory=list)
    tainted: bool = False
    argument_taint: dict[str, TrustLevel] = Field(default_factory=dict)
    notes: str | None = None

    @field_validator("origin_ref", "source_id")
    @classmethod
    def _validate_non_blank_optional(cls, v: str | None) -> str | None:
        if v is not None and not v.strip():
            raise ValueError("field cannot be blank whitespace")
        return v

    @field_validator("timestamp")
    @classmethod
    def _validate_tz_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError("provenance timestamp must be timezone-aware")
        return v

    @model_validator(mode="after")
    def _validate_consistency(self) -> "ProvenanceRecord":
        if self.tainted and self.trust_level == TrustLevel.TRUSTED:
            raise ValueError("Tainted provenance cannot claim TrustLevel.TRUSTED")
        if self.source == ProvenanceSource.UNKNOWN and self.trust_level == TrustLevel.TRUSTED:
            raise ValueError("Unknown provenance cannot claim TrustLevel.TRUSTED")
        return self

    @classmethod
    def untrusted(
        cls,
        source: ProvenanceSource,
        origin_ref: str | None = None,
        *,
        source_id: str | None = None,
        originating_action_id: str | None = None,
    ) -> "ProvenanceRecord":
        """Convenience constructor for untrusted/tainted provenance."""
        return cls(
            source=source,
            source_id=source_id,
            trust_level=TrustLevel.UNTRUSTED,
            origin_ref=origin_ref,
            originating_action_id=originating_action_id,
            tainted=True,
        )
