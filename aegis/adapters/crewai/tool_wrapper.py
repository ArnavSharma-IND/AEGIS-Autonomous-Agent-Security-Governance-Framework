"""Pre-execution CrewAI hook and controlled BaseTool wrapper."""

import json
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, create_model

from aegis.adapters.contracts import AdapterContext, AdapterLifecycleEventType
from aegis.adapters.crewai.adapter import CrewAIAdapter, ensure_crewai_installed
from aegis.adapters.crewai.context import bind_context_for_hook
from aegis.core.exceptions import (
    AegisError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
)


def create_aegis_before_tool_call_hook(
    adapter: CrewAIAdapter,
    context_provider: Callable[[Any], AdapterContext],
    *,
    approval_id_provider: Callable[[Any, ApprovalRequiredError], str | None] | None = None,
) -> Callable[[Any], bool | None]:
    """Create a CrewAI @before_tool_call hook enforcing pre-execution AEGIS authorization.

    Returns False to block unsafe/unapproved/unauthenticated tool calls before execution.
    Returns None to allow authorized calls to proceed.
    """

    def before_tool_call_hook(hook_context: Any) -> bool | None:
        base_ctx = context_provider(hook_context)
        ctx = bind_context_for_hook(base_ctx, hook_context)
        envelope = adapter.normalize(
            hook_context,
            agent_id=ctx.agent_id,
            principal_id=ctx.principal_id,
            principal_role=ctx.principal_role,
            auth_token=ctx.auth_token,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            provenance=ctx.provenance,
            delegation_chain=ctx.delegation_chain,
        )
        adapter._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_INVOCATION_REQUESTED,
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            execution_id=ctx.execution_id,
            action_id=envelope.action_id,
        )
        try:
            adapter._gateway._authorize(envelope)
            adapter._emit_lifecycle(
                AdapterLifecycleEventType.TOOL_INVOCATION_AUTHORIZED,
                agent_id=ctx.agent_id,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                execution_id=ctx.execution_id,
                action_id=envelope.action_id,
            )
            return None
        except ApprovalRequiredError as exc:
            adapter._emit_lifecycle(
                AdapterLifecycleEventType.APPROVAL_REQUIRED,
                agent_id=ctx.agent_id,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                execution_id=ctx.execution_id,
                action_id=envelope.action_id,
                details={"action_hash": exc.action_hash},
            )
            if approval_id_provider is not None:
                approval_id = approval_id_provider(hook_context, exc)
                if approval_id:
                    try:
                        adapter._gateway._authorize(envelope, approval_id=approval_id)
                        adapter._emit_lifecycle(
                            AdapterLifecycleEventType.APPROVAL_COMPLETED,
                            agent_id=ctx.agent_id,
                            session_id=ctx.session_id,
                            trace_id=ctx.trace_id,
                            execution_id=ctx.execution_id,
                            action_id=envelope.action_id,
                        )
                        return None
                    except AegisError:
                        return False
            return False
        except (AuthorizationDeniedError, IdentityError, ApprovalIntegrityError, ExecutionBoundaryError, AegisError) as exc:
            adapter._emit_lifecycle(
                AdapterLifecycleEventType.TOOL_INVOCATION_DENIED,
                agent_id=ctx.agent_id,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                execution_id=ctx.execution_id,
                action_id=envelope.action_id,
                details={"error_type": type(exc).__name__},
            )
            return False

    return before_tool_call_hook


def create_aegis_crewai_tool(
    *,
    tool_name: str,
    description: str,
    adapter: CrewAIAdapter,
    context_provider: Callable[[dict[str, Any]], AdapterContext],
    approval_id: str | None = None,
    arg_fields: dict[str, tuple[Any, Any]] | None = None,
) -> Any:
    """Create a CrewAI BaseTool subclass whose _run routes strictly through AEGIS gateway."""
    ensure_crewai_installed()
    from crewai.tools import BaseTool

    schema_fields = arg_fields or {
        "path": (str | None, None),
        "content": (str | None, None),
        "table": (str | None, None),
        "limit": (int | None, None),
        "recipient": (str | None, None),
        "body": (str | None, None),
        "query": (str | None, None),
    }
    args_schema: type[BaseModel] = create_model(f"AegisArgs_{tool_name}", **schema_fields)  # type: ignore[call-overload]

    _tool_name = tool_name
    _tool_desc = description
    _args_schema = args_schema

    class _AegisControlledCrewAITool(BaseTool):
        name: str = _tool_name
        description: str = _tool_desc
        args_schema: type[BaseModel] = _args_schema  # type: ignore[assignment]
        model_config = ConfigDict(arbitrary_types_allowed=True)

        def _run(self, **kwargs: Any) -> str:
            clean_args = {k: v for k, v in kwargs.items() if v is not None}
            ctx = context_provider(clean_args)
            try:
                res = adapter.execute(
                    {"tool_name": tool_name, "arguments": clean_args},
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

    return _AegisControlledCrewAITool()
