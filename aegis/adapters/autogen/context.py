"""Context extraction, provenance fallback, and handoff helpers for AutoGen."""

from datetime import UTC, datetime, timedelta
from typing import Any

from aegis.adapters.contracts import AdapterContext
from aegis.core.enums import OperationType, ProvenanceSource, TrustLevel
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord

_DEFAULT_TOOL_OPERATIONS: dict[str, OperationType] = {
    "read_file": OperationType.READ,
    "write_file": OperationType.WRITE,
    "delete_file": OperationType.DELETE,
    "search_documents": OperationType.SEARCH,
    "query_database": OperationType.QUERY,
    "send_message": OperationType.SEND,
    "fs_read_file": OperationType.READ,
    "fs_list_dir": OperationType.READ,
    "fs_stat_file": OperationType.READ,
    "fs_create_file": OperationType.WRITE,
    "fs_update_file": OperationType.WRITE,
    "http_get": OperationType.READ,
    "http_post": OperationType.SEND,
    "sqlite_select": OperationType.READ,
    "sqlite_inspect_tables": OperationType.READ,
    "sqlite_count_records": OperationType.READ,
    "sqlite_insert": OperationType.WRITE,
    "sqlite_update": OperationType.WRITE,
    "sqlite_delete": OperationType.DELETE,
}


def infer_operation(tool_name: str) -> OperationType:
    """Infer canonical OperationType from registered tool name."""
    return _DEFAULT_TOOL_OPERATIONS.get(tool_name, OperationType.UNKNOWN)


def infer_resource(args: dict[str, Any]) -> str | None:
    """Extract target resource identifier from AutoGen FunctionTool arguments."""
    for key in ("resource", "url", "path", "table", "recipient"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def conservative_autogen_provenance(
    base_provenance: ProvenanceRecord | None,
    *,
    from_agent_message: bool = False,
) -> ProvenanceRecord:
    """Return explicit provenance or conservative untrusted fallback.

    Agent-generated messages are NOT automatically trusted.
    """
    if base_provenance is not None:
        return base_provenance
    if from_agent_message:
        return ProvenanceRecord(
            source=ProvenanceSource.SUB_AGENT,
            trust_level=TrustLevel.SEMI_TRUSTED,
            tainted=False,
            notes="Inter-agent AutoGen message without explicit upstream provenance",
        )
    return ProvenanceRecord(
        source=ProvenanceSource.UNKNOWN,
        trust_level=TrustLevel.UNTRUSTED,
        tainted=True,
        notes="Conservative fallback: AutoGen context lacked explicit provenance",
    )


def build_handoff_context(
    parent_context: AdapterContext,
    *,
    child_agent_id: str,
    granted_scope: list[str],
    resource_scope: list[str] | None = None,
    ttl_seconds: int = 300,
    allow_redelegation: bool = False,
) -> AdapterContext:
    """Construct a child AdapterContext for an AutoGen handoff with explicit DelegationHop.

    Preserves originating principal, session, and provenance without elevating privileges.
    """
    now = datetime.now(UTC)
    parent_exp = (
        parent_context.delegation_chain[-1].expires_at
        if parent_context.delegation_chain
        else None
    )
    child_exp = now + timedelta(seconds=ttl_seconds)
    if parent_exp is not None and child_exp > parent_exp:
        child_exp = parent_exp

    hop = DelegationHop(
        delegator_id=parent_context.agent_id,
        delegatee_id=child_agent_id,
        parent_principal_id=parent_context.principal_id,
        child_principal_id=parent_context.principal_id,
        granted_scope=list(granted_scope),
        resource_scope=list(resource_scope or []),
        session_id=parent_context.session_id,
        depth=len(parent_context.delegation_chain) + 1,
        allow_redelegation=allow_redelegation,
        attenuated=True,
        issued_at=now,
        expires_at=child_exp,
    )
    return parent_context.model_copy(
        update={
            "agent_id": child_agent_id,
            "delegation_chain": [*parent_context.delegation_chain, hop],
        }
    )
