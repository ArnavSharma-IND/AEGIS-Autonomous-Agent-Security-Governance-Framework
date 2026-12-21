"""Controlled AutoGen FunctionTool wrappers routing strictly through AEGIS."""

import json
from collections.abc import Callable
from typing import Any

from aegis.adapters.autogen.adapter import AutoGenAdapter, ensure_autogen_installed
from aegis.adapters.contracts import AdapterContext, AdapterLifecycleEventType
from aegis.core.exceptions import AegisError


def create_aegis_autogen_tool(
    *,
    tool_name: str,
    description: str,
    adapter: AutoGenAdapter,
    context_provider: Callable[[dict[str, Any]], AdapterContext],
    approval_id: str | None = None,
) -> Any:
    """Create an autogen_core.tools.FunctionTool whose execution routes strictly via AEGIS."""
    ensure_autogen_installed()
    from autogen_core.tools import FunctionTool

    async def _execute_via_aegis(
        path: str | None = None,
        content: str | None = None,
        table: str | None = None,
        limit: int | None = None,
        recipient: str | None = None,
        body: str | None = None,
        query: str | None = None,
        url: str | None = None,
        payload: dict[str, Any] | None = None,
        row: dict[str, Any] | None = None,
        where: dict[str, Any] | None = None,
        set_values: dict[str, Any] | None = None,
    ) -> str:
        raw_args = {
            k: v
            for k, v in {
                "path": path,
                "content": content,
                "table": table,
                "limit": limit,
                "recipient": recipient,
                "body": body,
                "query": query,
                "url": url,
                "payload": payload,
                "row": row,
                "where": where,
                "set_values": set_values,
            }.items()
            if v is not None
        }
        ctx = context_provider(raw_args)
        adapter._emit_lifecycle(
            AdapterLifecycleEventType.AGENT_EXECUTION_STARTED,
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            execution_id=ctx.execution_id,
        )
        try:
            res = await adapter.execute_async(
                {"tool_name": tool_name, "arguments": raw_args},
                agent_id=ctx.agent_id,
                principal_id=ctx.principal_id,
                principal_role=ctx.principal_role,
                auth_token=ctx.auth_token,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                provenance=ctx.provenance,
                delegation_chain=ctx.delegation_chain,
                approval_id=approval_id,
            )
            return str(res["serialized_output"])
        except AegisError as exc:
            return json.dumps(
                {
                    "status": "DENIED_OR_BLOCKED",
                    "error_code": type(exc).__name__,
                    "message": str(exc),
                    "verified": False,
                }
            )

    return FunctionTool(
        func=_execute_via_aegis,
        name=tool_name,
        description=description,
    )
