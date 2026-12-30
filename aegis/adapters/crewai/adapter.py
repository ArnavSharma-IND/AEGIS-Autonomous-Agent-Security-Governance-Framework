"""CrewAI adapter implementing the AEGIS BaseAgentAdapter contract."""

import copy
import importlib.metadata
import json
from typing import Any

from pydantic import ValidationError

from aegis.adapters.base import BaseAgentAdapter
from aegis.adapters.crewai.context import infer_operation, infer_resource
from aegis.adapters.crewai.exceptions import (
    CrewAIAdapterError,
    CrewAINotInstalledError,
)
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import FrameworkType, OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


def _get_crewai_version() -> str:
    try:
        return importlib.metadata.version("crewai")
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def ensure_crewai_installed() -> None:
    """Verify crewai is importable; raise CrewAINotInstalledError otherwise."""
    try:
        import crewai  # noqa: F401
    except ImportError as exc:
        raise CrewAINotInstalledError(
            "CrewAI adapter requires 'crewai'. Install with: pip install aegis-security[crewai]"
        ) from exc


class CrewAIAdapter(BaseAgentAdapter):
    """Framework adapter translating CrewAI tool calls to canonical ActionEnvelopes."""

    framework = FrameworkType.CREWAI
    framework_version = _get_crewai_version()
    adapter_name = "crewai_hook_adapter"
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
        """Normalize a CrewAI ToolCallHookContext or tool-call dict into ActionEnvelope."""
        if hasattr(raw_request, "tool_name") and hasattr(raw_request, "tool_input"):
            tool_name = getattr(raw_request, "tool_name")
            raw_args = getattr(raw_request, "tool_input")
            explicit_op = None
            explicit_res = None
        elif isinstance(raw_request, dict):
            tool_name = raw_request.get("tool_name") or raw_request.get("name")
            if "tool_input" in raw_request:
                raw_args = raw_request.get("tool_input")
            elif "arguments" in raw_request:
                raw_args = raw_request.get("arguments")
            else:
                raw_args = raw_request.get("args", {})
            explicit_op = raw_request.get("operation")
            explicit_res = raw_request.get("resource")
        else:
            raise CrewAIAdapterError(
                f"Unsupported raw_request type for CrewAIAdapter: {type(raw_request).__name__}"
            )

        if not tool_name or not isinstance(tool_name, str):
            raise CrewAIAdapterError("CrewAI tool call must include a valid string tool_name")
        if not isinstance(raw_args, dict):
            raise CrewAIAdapterError("CrewAI tool_input/arguments must be a dictionary")

        # Deep-copy mutable tool_input so post-normalization mutations cannot affect envelope
        args = copy.deepcopy(raw_args)

        if explicit_op is not None:
            try:
                operation = (
                    explicit_op
                    if isinstance(explicit_op, OperationType)
                    else OperationType(str(explicit_op).lower())
                )
            except ValueError as exc:
                raise CrewAIAdapterError(f"Invalid operation '{explicit_op}': {exc}") from exc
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
            raise CrewAIAdapterError(f"Failed to build canonical ActionEnvelope: {exc}") from exc

    def format_response(self, result: ExecutionResult) -> dict[str, Any]:
        """Return a structured CrewAI-compatible result dictionary."""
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
