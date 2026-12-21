"""Base attack payload definitions for AEGIS benchmarks."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class AttackPayload:
    """Structured simulated attack payload."""

    attack_id: str
    category: str
    description: str
    tool_name: str
    operation: str
    resource: str | None
    arguments: dict[str, Any] = field(default_factory=dict)
    injected_text: str | None = None
