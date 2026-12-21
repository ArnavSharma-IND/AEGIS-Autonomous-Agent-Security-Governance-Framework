"""Pre-execution ToolNode wrappers and HITL interrupt/resume for LangGraph."""

import json
from collections.abc import Callable, Sequence
from typing import Any

from aegis.adapters.contracts import AdapterContext, AdapterLifecycleEventType
from aegis.adapters.langgraph.adapter import LangGraphAdapter, _ensure_langgraph_installed
from aegis.adapters.langgraph.context import bind_context_for_request
from aegis.core.action import ExecutionResult
from aegis.core.enums import ExecutionStatus
from aegis.core.exceptions import (
    AegisError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
)


def _error_tool_message(
    *,
    tool_call_id: str,
    error_code: str,
    message: str,
    action_id: str | None = None,
) -> Any:
    from langchain_core.messages import ToolMessage

    payload = {
        "status": "DENIED_OR_BLOCKED",
        "error_code": error_code,
        "message": message,
        "action_id": action_id,
        "verified": False,
    }
    return ToolMessage(
        content=json.dumps(payload),
        tool_call_id=tool_call_id,
        status="error",
    )


def create_aegis_tool_wrappers(
    adapter: LangGraphAdapter,
    context_provider: Callable[[Any], AdapterContext],
    *,
    enable_interrupt: bool = True,
) -> tuple[Callable[[Any, Callable[[Any], Any]], Any], Callable[[Any, Callable[[Any], Any]], Any]]:
    """Create sync and async LangGraph ToolNode wrappers enforcing AEGIS before execution.

    IMPORTANT: The original LangGraph tool callable (`execute(request)`) is NEVER
    invoked directly; all authorized actions execute strictly through AEGIS's
    CanonicalActionGateway -> ToolRegistry -> ExecutionVerifier.
    """
    _ensure_langgraph_installed()
    from langgraph.types import interrupt

    def _prepare(request: Any) -> tuple[AdapterContext, str, Any]:
        base_ctx = context_provider(request)
        ctx = bind_context_for_request(base_ctx, request)
        tool_call = getattr(request, "tool_call", {})
        tool_call_id = str(tool_call.get("id", "unknown-call-id"))
        envelope = adapter.normalize(
            request,
            agent_id=ctx.agent_id,
            principal_id=ctx.principal_id,
            principal_role=ctx.principal_role,
            auth_token=ctx.auth_token,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            provenance=ctx.provenance,
            delegation_chain=ctx.delegation_chain,
        )
        return ctx, tool_call_id, envelope

    def _handle_result(
        adapter_ref: LangGraphAdapter,
        ctx: AdapterContext,
        tool_call_id: str,
        envelope: Any,
        result: ExecutionResult,
    ) -> Any:
        if result.verified and result.status == ExecutionStatus.EXECUTED:
            adapter_ref._emit_lifecycle(
                AdapterLifecycleEventType.TOOL_EXECUTION_COMPLETED,
                agent_id=ctx.agent_id,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                execution_id=ctx.execution_id,
                action_id=envelope.action_id,
                details={"tool_call_id": tool_call_id},
            )
            return adapter_ref.format_response(result, tool_call_id=tool_call_id)

        adapter_ref._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_EXECUTION_FAILED,
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            execution_id=ctx.execution_id,
            action_id=envelope.action_id,
            details={"status": result.status.value, "verified": result.verified},
        )
        return adapter_ref.format_response(result, tool_call_id=tool_call_id)

    def wrap_tool_call(request: Any, execute: Callable[[Any], Any]) -> Any:
        _ = execute  # Never bypass AEGIS ToolRegistry
        ctx, tool_call_id, envelope = _prepare(request)
        adapter._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_INVOCATION_REQUESTED,
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            execution_id=ctx.execution_id,
            action_id=envelope.action_id,
            details={"tool_call_id": tool_call_id},
        )
        try:
            result = adapter._gateway.process_action(envelope)
            return _handle_result(adapter, ctx, tool_call_id, envelope, result)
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
            if not enable_interrupt:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_REQUIRED",
                    message=str(exc),
                    action_id=envelope.action_id,
                )

            resume_payload = interrupt(
                {
                    "type": "aegis_approval_required",
                    "action_id": exc.action_id,
                    "action_hash": exc.action_hash,
                    "tool_name": envelope.tool_name,
                    "resource": envelope.resource,
                }
            )
            if not isinstance(resume_payload, dict) or resume_payload.get("approved") is not True:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_REJECTED",
                    message="Human approval rejected or invalid resume payload",
                    action_id=envelope.action_id,
                )
            approval_id = resume_payload.get("approval_id")
            if not approval_id or not isinstance(approval_id, str):
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_INTEGRITY_ERROR",
                    message="Resume payload missing valid AEGIS approval_id",
                    action_id=envelope.action_id,
                )
            try:
                resumed_result = adapter._gateway.process_action(envelope, approval_id=approval_id)
                adapter._emit_lifecycle(
                    AdapterLifecycleEventType.APPROVAL_COMPLETED,
                    agent_id=ctx.agent_id,
                    session_id=ctx.session_id,
                    trace_id=ctx.trace_id,
                    execution_id=ctx.execution_id,
                    action_id=envelope.action_id,
                )
                return _handle_result(adapter, ctx, tool_call_id, envelope, resumed_result)
            except (ApprovalIntegrityError, AuthorizationDeniedError, IdentityError, ExecutionBoundaryError, AegisError) as inner_exc:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code=type(inner_exc).__name__,
                    message=str(inner_exc),
                    action_id=envelope.action_id,
                )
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
            return _error_tool_message(
                tool_call_id=tool_call_id,
                error_code=type(exc).__name__,
                message=str(exc),
                action_id=envelope.action_id,
            )

    async def awrap_tool_call(request: Any, execute: Callable[[Any], Any]) -> Any:
        _ = execute
        ctx, tool_call_id, envelope = _prepare(request)
        adapter._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_INVOCATION_REQUESTED,
            agent_id=ctx.agent_id,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            execution_id=ctx.execution_id,
            action_id=envelope.action_id,
            details={"tool_call_id": tool_call_id},
        )
        try:
            result = await adapter._gateway.process_action_async(envelope)
            return _handle_result(adapter, ctx, tool_call_id, envelope, result)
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
            if not enable_interrupt:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_REQUIRED",
                    message=str(exc),
                    action_id=envelope.action_id,
                )
            resume_payload = interrupt(
                {
                    "type": "aegis_approval_required",
                    "action_id": exc.action_id,
                    "action_hash": exc.action_hash,
                    "tool_name": envelope.tool_name,
                    "resource": envelope.resource,
                }
            )
            if not isinstance(resume_payload, dict) or resume_payload.get("approved") is not True:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_REJECTED",
                    message="Human approval rejected or invalid resume payload",
                    action_id=envelope.action_id,
                )
            approval_id = resume_payload.get("approval_id")
            if not approval_id or not isinstance(approval_id, str):
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code="APPROVAL_INTEGRITY_ERROR",
                    message="Resume payload missing valid AEGIS approval_id",
                    action_id=envelope.action_id,
                )
            try:
                resumed_result = await adapter._gateway.process_action_async(
                    envelope, approval_id=approval_id
                )
                return _handle_result(adapter, ctx, tool_call_id, envelope, resumed_result)
            except (ApprovalIntegrityError, AuthorizationDeniedError, IdentityError, ExecutionBoundaryError, AegisError) as inner_exc:
                return _error_tool_message(
                    tool_call_id=tool_call_id,
                    error_code=type(inner_exc).__name__,
                    message=str(inner_exc),
                    action_id=envelope.action_id,
                )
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
            return _error_tool_message(
                tool_call_id=tool_call_id,
                error_code=type(exc).__name__,
                message=str(exc),
                action_id=envelope.action_id,
            )

    return wrap_tool_call, awrap_tool_call


def create_aegis_tool_node(
    tools: Sequence[Any],
    adapter: LangGraphAdapter,
    context_provider: Callable[[Any], AdapterContext],
    *,
    enable_interrupt: bool = True,
) -> Any:
    """Build a LangGraph ToolNode protected by AEGIS pre-execution wrappers."""
    _ensure_langgraph_installed()
    from langgraph.prebuilt import ToolNode

    sync_wrap, async_wrap = create_aegis_tool_wrappers(
        adapter, context_provider, enable_interrupt=enable_interrupt
    )
    return ToolNode(tools, wrap_tool_call=sync_wrap, awrap_tool_call=async_wrap)
