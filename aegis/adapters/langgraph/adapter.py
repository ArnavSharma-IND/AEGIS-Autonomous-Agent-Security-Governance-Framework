"""LangGraph adapter implementing the AEGIS BaseAgentAdapter contract."""

import importlib.metadata
import json
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from pydantic import ValidationError

from aegis.adapters.base import BaseAgentAdapter
from aegis.adapters.langgraph.context import infer_operation, infer_resource
from aegis.adapters.langgraph.exceptions import (
    LangGraphAdapterError,
    LangGraphNotInstalledError,
)
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import ExecutionStatus, FrameworkType, OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


def _get_langgraph_version() -> str:
    try:
        return importlib.metadata.version("langgraph")
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _ensure_langgraph_installed() -> None:
    try:
        import langgraph  # noqa: F401
        import langchain_core  # noqa: F401
    except ImportError as exc:
        raise LangGraphNotInstalledError(
            "LangGraph adapter requires 'langgraph' and 'langchain-core'. "
            "Install with: pip install aegis-security[langgraph]"
        ) from exc


class LangGraphAdapter(BaseAgentAdapter):
    """Framework adapter translating LangGraph tool calls to canonical ActionEnvelopes."""

    framework = FrameworkType.LANGGRAPH
    framework_version = _get_langgraph_version()
    adapter_name = "langgraph_toolnode_adapter"
    adapter_version = "0.1.0"

    def normalize(
        self,
        raw_request: Any,
        *,
        agent_id: str,
        principal_id: str,
        principal_role: str = "default",
        auth_token: str | None = None,
        session_id: str = "default-session",
        trace_id: str = "default-trace",
        provenance: ProvenanceRecord | None = None,
        delegation_chain: list[DelegationHop] | None = None,
    ) -> ActionEnvelope:
        """Normalize a LangGraph ToolCallRequest, ToolCall dict, or canonical dict."""
        tool_call = getattr(raw_request, "tool_call", None)
        tool_call_id: str | None = None
        if isinstance(tool_call, dict):
            tool_name = tool_call.get("name")
            args = tool_call.get("args", {})
            tool_call_id = tool_call.get("id")
            explicit_op = None
            explicit_res = None
        elif isinstance(raw_request, dict):
            if "name" in raw_request and "args" in raw_request:
                tool_name = raw_request.get("name")
                args = raw_request.get("args", {})
                tool_call_id = raw_request.get("id")
                explicit_op = raw_request.get("operation")
                explicit_res = raw_request.get("resource")
            elif "tool_name" in raw_request:
                tool_name = raw_request.get("tool_name")
                args = raw_request.get("arguments", {})
                explicit_op = raw_request.get("operation")
                explicit_res = raw_request.get("resource")
            else:
                raise LangGraphAdapterError("LangGraph raw_request must contain 'name'+'args' or 'tool_name'")
        else:
            raise LangGraphAdapterError(
                f"Unsupported raw_request type for LangGraphAdapter: {type(raw_request).__name__}"
            )

        if not tool_name or not isinstance(tool_name, str):
            raise LangGraphAdapterError("LangGraph tool call must include a valid string tool name")
        if not isinstance(args, dict):
            raise LangGraphAdapterError("LangGraph tool call arguments must be a dictionary")

        if explicit_op is not None:
            try:
                operation = (
                    explicit_op
                    if isinstance(explicit_op, OperationType)
                    else OperationType(str(explicit_op).lower())
                )
            except ValueError as exc:
                raise LangGraphAdapterError(f"Invalid operation '{explicit_op}': {exc}") from exc
        else:
            operation = infer_operation(tool_name, args)

        resource = explicit_res if explicit_res is not None else infer_resource(args)

        envelope_kwargs: dict[str, Any] = {
            "trace_id": trace_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "principal_id": principal_id,
            "principal_role": principal_role,
            "auth_token": auth_token,
            "framework": self.framework,
            "tool_name": tool_name,
            "operation": operation,
            "resource": resource,
            "arguments": args,
            "provenance": provenance or ProvenanceRecord(),
            "delegation_chain": delegation_chain or [],
        }
        if tool_call_id:
            # Deterministic across LangGraph interrupt/resume replays for the same tool_call_id
            envelope_kwargs["action_id"] = str(
                uuid5(NAMESPACE_URL, f"langgraph:{session_id}:{trace_id}:{tool_call_id}")
            )

        try:
            return ActionEnvelope(**envelope_kwargs)
        except ValidationError as exc:
            raise LangGraphAdapterError(f"Failed to build canonical ActionEnvelope: {exc}") from exc

    def format_response(
        self,
        result: ExecutionResult,
        *,
        tool_call_id: str | None = None,
    ) -> Any:
        """Translate ExecutionResult to a LangGraph-compatible dict or ToolMessage."""
        payload = {
            "action_id": result.action_id,
            "authorization_id": result.authorization_id,
            "execution_id": result.execution_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
            "verified": result.verified,
        }
        if tool_call_id is not None:
            _ensure_langgraph_installed()
            from langchain_core.messages import ToolMessage

            is_success = result.status == ExecutionStatus.EXECUTED and result.verified
            return ToolMessage(
                content=json.dumps(payload, default=str),
                tool_call_id=tool_call_id,
                status="success" if is_success else "error",
            )
        return payload
