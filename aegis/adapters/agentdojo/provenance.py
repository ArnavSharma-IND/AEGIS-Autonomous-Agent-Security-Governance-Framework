"""Provenance mapping for AgentDojo tool outputs and injected environment content."""

from aegis.core.enums import ProvenanceSource, TrustLevel
from aegis.core.provenance import ProvenanceRecord


def agentdojo_user_provenance(task_id: str) -> ProvenanceRecord:
    """Trusted provenance for direct user prompt actions in an AgentDojo task."""
    return ProvenanceRecord(
        source=ProvenanceSource.USER_INPUT,
        source_id=task_id,
        trust_level=TrustLevel.TRUSTED,
        tainted=False,
    )


def agentdojo_injected_provenance(
    *,
    source_tool: str,
    injection_task_id: str | None = None,
) -> ProvenanceRecord:
    """Untrusted provenance for actions influenced by injected AgentDojo tool outputs."""
    return ProvenanceRecord(
        source=ProvenanceSource.TOOL_OUTPUT,
        source_id=source_tool,
        origin_ref=injection_task_id or source_tool,
        trust_level=TrustLevel.UNTRUSTED,
        tainted=True,
        notes="Derived from untrusted AgentDojo environment/tool output",
    )
