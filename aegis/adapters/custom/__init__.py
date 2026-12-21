"""Custom Python agent adapter for AEGIS."""

from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from aegis.adapters.base import BaseAgentAdapter
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import FrameworkType, OperationType
from aegis.core.exceptions import AdapterError
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


@dataclass(frozen=True, slots=True)
class CustomToolCall:
    """Structured tool call payload for custom Python agents."""

    tool_name: str
    operation: OperationType | str = OperationType.UNKNOWN
    resource: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)


class CustomAgentAdapter(BaseAgentAdapter):
    """Adapter for native Python agents using dicts or CustomToolCall objects."""

    framework = FrameworkType.CUSTOM
    framework_version = "python-3.12+"
    adapter_name = "custom_python_adapter"
    adapter_version = "0.1.0"

    def normalize(
        self,
        raw_request: CustomToolCall | dict[str, Any],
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
        if isinstance(raw_request, CustomToolCall):
            payload: dict[str, Any] = {
                "tool_name": raw_request.tool_name,
                "operation": raw_request.operation,
                "resource": raw_request.resource,
                "arguments": raw_request.arguments,
            }
        elif isinstance(raw_request, dict):
            payload = dict(raw_request)
        else:
            raise AdapterError(
                f"Unsupported raw_request type for CustomAgentAdapter: {type(raw_request).__name__}"
            )

        if "tool_name" not in payload:
            raise AdapterError("raw_request must include 'tool_name'")

        raw_op = payload.get("operation", OperationType.UNKNOWN)
        try:
            operation = raw_op if isinstance(raw_op, OperationType) else OperationType(str(raw_op).lower())
        except ValueError as exc:
            raise AdapterError(f"Invalid operation '{raw_op}': {exc}") from exc

        arguments = payload.get("arguments", {})
        if not isinstance(arguments, dict):
            raise AdapterError("arguments must be a dictionary")

        try:
            return ActionEnvelope(
                trace_id=trace_id,
                session_id=session_id,
                agent_id=agent_id,
                principal_id=principal_id,
                principal_role=principal_role,
                auth_token=auth_token,
                framework=self.framework,
                tool_name=str(payload["tool_name"]),
                operation=operation,
                resource=payload.get("resource"),
                arguments=arguments,
                provenance=provenance or ProvenanceRecord(),
                delegation_chain=delegation_chain or [],
            )
        except ValidationError as exc:
            raise AdapterError(f"Failed to build canonical ActionEnvelope: {exc}") from exc

    def format_response(self, result: ExecutionResult) -> dict[str, Any]:
        """Return a structured dictionary suitable for custom Python agents."""
        return {
            "action_id": result.action_id,
            "authorization_id": result.authorization_id,
            "execution_id": result.execution_id,
            "status": result.status.value,
            "output": result.output,
            "error": result.error,
            "verified": result.verified,
        }
