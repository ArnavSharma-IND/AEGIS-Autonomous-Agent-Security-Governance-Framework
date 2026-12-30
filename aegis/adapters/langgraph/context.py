"""Context extraction and tool-call normalization helpers for LangGraph."""

from typing import Any

from aegis.adapters.contracts import AdapterContext
from aegis.core.enums import OperationType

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


def infer_operation(tool_name: str, args: dict[str, Any]) -> OperationType:
    """Infer canonical OperationType from registered tool name without granting privileges."""
    if tool_name in _DEFAULT_TOOL_OPERATIONS:
        return _DEFAULT_TOOL_OPERATIONS[tool_name]
    return OperationType.UNKNOWN


def infer_resource(args: dict[str, Any]) -> str | None:
    """Extract target resource identifier from LangGraph tool arguments."""
    for key in ("resource", "url", "path", "table", "recipient"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def extract_langgraph_metadata(request: Any) -> dict[str, Any]:
    """Extract allowlisted LangGraph metadata from a ToolCallRequest or ToolCall dict."""
    meta: dict[str, Any] = {}
    tool_call = getattr(request, "tool_call", None)
    if isinstance(tool_call, dict) and tool_call.get("id"):
        meta["tool_call_id"] = str(tool_call["id"])
    elif isinstance(request, dict) and request.get("id"):
        meta["tool_call_id"] = str(request["id"])

    runtime = getattr(request, "runtime", None)
    config = getattr(runtime, "config", None) if runtime is not None else None
    if isinstance(config, dict):
        configurable = config.get("configurable", {})
        if isinstance(configurable, dict) and configurable.get("thread_id"):
            meta["framework_run_id"] = str(configurable["thread_id"])
    return meta


def bind_context_for_request(base_context: AdapterContext, request: Any) -> AdapterContext:
    """Merge allowlisted LangGraph request metadata into an authenticated AdapterContext.

    Graph state is NEVER trusted for principal_id, principal_role, or auth_token.
    """
    extracted = extract_langgraph_metadata(request)
    merged_meta = {**base_context.framework_metadata, **extracted}
    return base_context.model_copy(update={"framework_metadata": merged_meta})
