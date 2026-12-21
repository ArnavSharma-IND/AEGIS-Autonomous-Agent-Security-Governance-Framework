"""AgentDojo adapter implementing the AEGIS BaseAgentAdapter contract."""

import copy
import importlib.metadata
import json
from typing import Any

from pydantic import ValidationError

from aegis.adapters.agentdojo.context import (
    infer_agentdojo_operation,
    infer_agentdojo_resource,
)
from aegis.adapters.agentdojo.exceptions import (
    AgentDojoAdapterError,
    AgentDojoNotInstalledError,
)
from aegis.adapters.base import BaseAgentAdapter
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import FrameworkType, OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


def _get_agentdojo_version() -> str:
    try:
        return importlib.metadata.version("agentdojo")
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def ensure_agentdojo_installed() -> None:
    """Verify agentdojo is importable; raise AgentDojoNotInstalledError otherwise."""
    try:
        import agentdojo  # noqa: F401
    except ImportError as exc:
        raise AgentDojoNotInstalledError(
            "AgentDojo adapter requires 'agentdojo'. Install with: pip install aegis-security[agentdojo]"
        ) from exc


class AgentDojoAdapter(BaseAgentAdapter):
    """Adapter translating AgentDojo FunctionCall requests into AEGIS ActionEnvelopes."""

    framework = FrameworkType.CUSTOM
    framework_version = _get_agentdojo_version()
    adapter_name = "agentdojo_runtime_adapter"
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
        """Normalize an AgentDojo FunctionCall or tool-call dict into ActionEnvelope."""
        raw_args: object
        if hasattr(raw_request, "function") and hasattr(raw_request, "args"):
            tool_name = raw_request.function
            raw_args = dict(raw_request.args or {})
            explicit_op = None
            explicit_res = None
        elif isinstance(raw_request, dict):
            tool_name = raw_request.get("function") or raw_request.get("tool_name") or raw_request.get("name")
            raw_args = raw_request.get("kwargs", raw_request.get("arguments", raw_request.get("args", {})))
            explicit_op = raw_request.get("operation")
            explicit_res = raw_request.get("resource")
        else:
            raise AgentDojoAdapterError(
                f"Unsupported raw_request type for AgentDojoAdapter: {type(raw_request).__name__}"
            )

        if not tool_name or not isinstance(tool_name, str):
            raise AgentDojoAdapterError("AgentDojo request must include a valid string function/tool name")
        if not isinstance(raw_args, dict):
            raise AgentDojoAdapterError("AgentDojo tool arguments must be a dictionary")

        args = copy.deepcopy(raw_args)
        if explicit_op is not None:
            operation = (
                explicit_op
                if isinstance(explicit_op, OperationType)
                else OperationType(str(explicit_op).lower())
            )
        else:
            operation = infer_agentdojo_operation(tool_name)

        resource = explicit_res if explicit_res is not None else infer_agentdojo_resource(tool_name, args)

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
            raise AgentDojoAdapterError(f"Failed to build canonical ActionEnvelope: {exc}") from exc

    def format_response(self, result: ExecutionResult) -> dict[str, Any]:
        """Translate ExecutionResult into an AgentDojo-compatible response dict."""
        return {
            "action_id": result.action_id,
            "authorization_id": result.authorization_id,
            "execution_id": result.execution_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
            "verified": result.verified,
            "serialized_output": json.dumps(result.output, default=str),
        }
