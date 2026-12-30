"""M3.4c: Unified wrapper over the real AEGIS adapters (custom, LangGraph, CrewAI, AutoGen)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from aegis.adapters.autogen.adapter import AutoGenAdapter
from aegis.adapters.crewai.adapter import CrewAIAdapter
from aegis.adapters.langgraph.adapter import LangGraphAdapter
from aegis.core.action import ActionEnvelope
from aegis.core.enums import FrameworkType, OperationType
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway

SUPPORTED_FRAMEWORKS: tuple[str, ...] = ("custom", "langgraph", "crewai", "autogen")


def build_normalization_gateway() -> CanonicalActionGateway:
    """Build a real CanonicalActionGateway instance for adapter normalization parity checks."""
    sandbox = MockSandbox(Path(tempfile.gettempdir()) / "aegis_m34_norm")
    registry = ToolRegistry(sandbox)
    policy = DeterministicPolicyEvaluator(policies=[])
    return CanonicalActionGateway(policy, ActionDispatcher(registry))


def get_framework_versions() -> dict[str, str]:
    """Return actual installed framework versions reported by the real adapters."""
    return {
        "custom": "aegis-builtin",
        "langgraph": LangGraphAdapter.framework_version,
        "crewai": CrewAIAdapter.framework_version,
        "autogen": AutoGenAdapter.framework_version,
    }


def normalize_via_framework(
    framework: str,
    *,
    tool_name: str,
    operation: OperationType,
    arguments: dict[str, Any],
    agent_id: str,
    principal_id: str,
    session_id: str,
    trace_id: str,
    resource: str = "",
    gateway: CanonicalActionGateway | None = None,
) -> ActionEnvelope:
    """Normalize a tool call through the real framework adapter into a canonical ActionEnvelope."""
    gw = gateway or build_normalization_gateway()
    if framework == "custom":
        return ActionEnvelope(
            trace_id=trace_id,
            session_id=session_id,
            agent_id=agent_id,
            principal_id=principal_id,
            framework=FrameworkType.CUSTOM,
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            arguments=dict(arguments),
        )
    if framework == "langgraph":
        raw_lg = {
            "name": tool_name,
            "args": dict(arguments),
            "operation": operation.value,
            "resource": resource,
            "id": f"lg-{trace_id}",
        }
        return LangGraphAdapter(gw).normalize(
            raw_lg,
            agent_id=agent_id,
            principal_id=principal_id,
            session_id=session_id,
            trace_id=trace_id,
        )
    if framework == "crewai":
        raw_crew = {
            "tool_name": tool_name,
            "tool_input": dict(arguments),
            "operation": operation.value,
            "resource": resource,
        }
        return CrewAIAdapter(gw).normalize(
            raw_crew,
            agent_id=agent_id,
            principal_id=principal_id,
            session_id=session_id,
            trace_id=trace_id,
        )
    if framework == "autogen":
        raw_ag = {
            "name": tool_name,
            "arguments": json.dumps(arguments, sort_keys=True),
            "operation": operation.value,
            "resource": resource,
        }
        return AutoGenAdapter(gw).normalize(
            raw_ag,
            agent_id=agent_id,
            principal_id=principal_id,
            session_id=session_id,
            trace_id=trace_id,
        )
    raise ValueError(f"Unsupported framework '{framework}'; expected {SUPPORTED_FRAMEWORKS}")
