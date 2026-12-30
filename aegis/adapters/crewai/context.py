"""Context extraction and security boundary helpers for CrewAI."""

from typing import Any

from aegis.adapters.contracts import AdapterContext
from aegis.core.enums import OperationType, ProvenanceSource, TrustLevel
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
    """Extract target resource identifier from CrewAI tool_input."""
    for key in ("resource", "url", "path", "table", "recipient"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def extract_crewai_metadata(hook_context: Any) -> dict[str, Any]:
    """Extract allowlisted correlation metadata from a CrewAI ToolCallHookContext.

    NEVER extracts principal_id, principal_role, or privileges from agent.role,
    agent.backstory, or task.description.
    """
    meta: dict[str, Any] = {}
    task = getattr(hook_context, "task", None)
    if task is not None:
        task_name = getattr(task, "name", None) or getattr(task, "id", None)
        if task_name:
            meta["task_name"] = str(task_name)
    crew = getattr(hook_context, "crew", None)
    if crew is not None:
        crew_id = getattr(crew, "id", None)
        if crew_id:
            meta["framework_run_id"] = str(crew_id)
    return meta


def conservative_crewai_provenance(base_provenance: ProvenanceRecord | None) -> ProvenanceRecord:
    """Return base provenance or conservative UNKNOWN/UNTRUSTED fallback if missing."""
    if base_provenance is not None:
        return base_provenance
    return ProvenanceRecord(
        source=ProvenanceSource.UNKNOWN,
        trust_level=TrustLevel.UNTRUSTED,
        tainted=True,
        notes="Conservative fallback: CrewAI context lacked explicit provenance",
    )


def bind_context_for_hook(base_context: AdapterContext, hook_context: Any) -> AdapterContext:
    """Merge allowlisted CrewAI correlation metadata into an authenticated AdapterContext."""
    extracted = extract_crewai_metadata(hook_context)
    merged_meta = {**base_context.framework_metadata, **extracted}
    return base_context.model_copy(update={"framework_metadata": merged_meta})
