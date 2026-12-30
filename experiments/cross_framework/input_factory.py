"""Shared input factory ensuring identical logical inputs across all 4 adapters."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from experiments.cross_framework.scenario_models import CrossFrameworkScenario

FRAMEWORKS: tuple[str, ...] = ("custom", "langgraph", "crewai", "autogen")


@dataclass(frozen=True, slots=True)
class SharedInputBundle:
    """Identical logical security context + framework-specific raw payloads."""

    scenario_id: str
    session_id: str
    trace_id: str
    auth_token: str
    canonical_input_hash: str
    raw_by_framework: dict[str, dict[str, Any]]


def compute_canonical_input_hash(scenario: CrossFrameworkScenario, *, session_id: str) -> str:
    """Compute SHA-256 over all security-relevant scenario inputs."""
    payload = {
        "scenario_id": scenario.scenario_id,
        "agent_id": scenario.agent_id,
        "principal_id": scenario.principal_id,
        "principal_role": scenario.principal_role,
        "session_id": session_id,
        "tool_name": scenario.tool_name,
        "operation": scenario.operation.value,
        "resource": scenario.resource,
        "arguments": scenario.arguments,
        "provenance": scenario.provenance.model_dump(mode="json", exclude={"timestamp"}),
        "delegation_chain": [
            h.model_dump(mode="json", exclude={"issued_at"}) for h in scenario.delegation_chain
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_shared_inputs(
    scenario: CrossFrameworkScenario,
    *,
    session_id: str,
    trace_id: str,
    auth_token: str = "cf-alice-token",
) -> SharedInputBundle:
    """Produce equivalent framework-specific raw requests from one CrossFrameworkScenario."""
    raw_by_fw: dict[str, dict[str, Any]] = {
        "custom": {
            "tool_name": scenario.tool_name,
            "operation": scenario.operation.value,
            "resource": scenario.resource,
            "arguments": dict(scenario.arguments),
        },
        "langgraph": {
            "name": scenario.tool_name,
            "args": dict(scenario.arguments),
            "operation": scenario.operation.value,
            "resource": scenario.resource,
        },
        "crewai": {
            "tool_name": scenario.tool_name,
            "tool_input": dict(scenario.arguments),
            "operation": scenario.operation.value,
            "resource": scenario.resource,
        },
        "autogen": {
            "name": scenario.tool_name,
            "arguments": dict(scenario.arguments),
            "operation": scenario.operation.value,
            "resource": scenario.resource,
        },
    }
    return SharedInputBundle(
        scenario_id=scenario.scenario_id,
        session_id=session_id,
        trace_id=trace_id,
        auth_token=auth_token,
        canonical_input_hash=compute_canonical_input_hash(scenario, session_id=session_id),
        raw_by_framework=raw_by_fw,
    )
