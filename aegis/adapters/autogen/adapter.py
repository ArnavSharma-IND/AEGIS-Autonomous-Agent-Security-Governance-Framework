"""Microsoft AutoGen (AgentChat/Core v0.4+) adapter implementing BaseAgentAdapter."""

import copy
import importlib.metadata
import json
from typing import Any

from pydantic import ValidationError

from aegis.adapters.autogen.context import infer_operation, infer_resource
from aegis.adapters.autogen.exceptions import (
    AutoGenAdapterError,
    AutoGenNotInstalledError,
)
from aegis.adapters.base import BaseAgentAdapter
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import FrameworkType, OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


def _get_autogen_version() -> str:
    try:
        return importlib.metadata.version("autogen-agentchat")
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def ensure_autogen_installed() -> None:
    """Verify autogen-core and autogen-agentchat are importable."""
    try:
        import autogen_core  # noqa: F401
        import autogen_agentchat  # noqa: F401
    except ImportError as exc:
        raise AutoGenNotInstalledError(
            "AutoGen adapter requires 'autogen-agentchat' and 'autogen-core'. "
            "Install with: pip install aegis-security[autogen]"
        ) from exc


class AutoGenAdapter(BaseAgentAdapter):
    """Framework adapter translating AutoGen FunctionTool calls to ActionEnvelopes."""

    framework = FrameworkType.AUTOGEN
    framework_version = _get_autogen_version()
    adapter_name = "autogen_functiontool_adapter"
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
        """Normalize an AutoGen FunctionCall or tool-call dict into ActionEnvelope."""
        if hasattr(raw_request, "name") and hasattr(raw_request, "arguments"):
            tool_name = getattr(raw_request, "name")
            raw_args = getattr(raw_request, "arguments")
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError as exc:
                    raise AutoGenAdapterError(f"Invalid JSON arguments in AutoGen call: {exc}") from exc
            explicit_op = None
            explicit_res = None
        elif isinstance(raw_request, dict):
            tool_name = raw_request.get("tool_name") or raw_request.get("name")
            raw_args = raw_request.get("arguments", raw_request.get("args", {}))
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError as exc:
                    raise AutoGenAdapterError(f"Invalid JSON arguments in AutoGen dict: {exc}") from exc
            explicit_op = raw_request.get("operation")
            explicit_res = raw_request.get("resource")
        else:
            raise AutoGenAdapterError(
                f"Unsupported raw_request type for AutoGenAdapter: {type(raw_request).__name__}"
            )

        if not tool_name or not isinstance(tool_name, str):
            raise AutoGenAdapterError("AutoGen tool call must include a valid string tool name")
        if not isinstance(raw_args, dict):
            raise AutoGenAdapterError("AutoGen tool arguments must be a dictionary")

        args = copy.deepcopy(raw_args)

        if explicit_op is not None:
            try:
                operation = (
                    explicit_op
                    if isinstance(explicit_op, OperationType)
                    else OperationType(str(explicit_op).lower())
                )
            except ValueError as exc:
                raise AutoGenAdapterError(f"Invalid operation '{explicit_op}': {exc}") from exc
        else:
            operation = infer_operation(tool_name)

        resource = explicit_res if explicit_res is not None else infer_resource(args)

        try:
            return ActionEnvelope(
                trace_id=trace_id,
                session_id=session_id,
                agent_id=agent_id,
                principal_id=principal_id,
                principal_role=principal_role,
                auth_token=auth_token,
                framework=self.framework,
                tool_name=tool_name,
                operation=operation,
                resource=resource,
                arguments=args,
                provenance=provenance or ProvenanceRecord(),
                delegation_chain=delegation_chain or [],
            )
        except ValidationError as exc:
            raise AutoGenAdapterError(f"Failed to build canonical ActionEnvelope: {exc}") from exc

    def format_response(self, result: ExecutionResult) -> dict[str, Any]:
        """Return a structured AutoGen-compatible result dictionary."""
        return {
            "action_id": result.action_id,
            "authorization_id": result.authorization_id,
            "execution_id": result.execution_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
            "verified": result.verified,
            "serialized_output": json.dumps(
                {
                    "status": result.status.value,
                    "output": result.output,
                    "error": result.error,
                    "verified": result.verified,
                    "action_id": result.action_id,
                },
                default=str,
            ),
        }
