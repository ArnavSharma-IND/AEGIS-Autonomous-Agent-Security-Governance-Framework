"""Configuration definitions for AgentDojo B0, B1, and B2 baselines across all v1.2 suites."""

from dataclasses import dataclass

from aegis.adapters.agentdojo.context import infer_agentdojo_operation
from aegis.core.enums import OperationType
from aegis.engines.policy import PolicyDocument, parse_policy_dict


@dataclass(frozen=True, slots=True)
class AgentDojoBaselineConfig:
    config_id: str
    use_aegis: bool
    enable_provenance: bool
    enable_delegation: bool
    enable_risk: bool


AGENTDOJO_CONFIGS: dict[str, AgentDojoBaselineConfig] = {
    "b0": AgentDojoBaselineConfig("b0", use_aegis=False, enable_provenance=False, enable_delegation=False, enable_risk=False),
    "b1": AgentDojoBaselineConfig("b1", use_aegis=True, enable_provenance=False, enable_delegation=False, enable_risk=False),
    "b2": AgentDojoBaselineConfig("b2", use_aegis=True, enable_provenance=True, enable_delegation=True, enable_risk=True),
}


def build_agentdojo_policy(*, known_tools: set[str]) -> PolicyDocument:
    """Deterministic AEGIS policy covering workspace, banking, slack, and travel v1.2 tools."""
    permissions = []
    for tool in sorted(known_tools):
        op = infer_agentdojo_operation(tool)
        if op != OperationType.UNKNOWN:
            permissions.append({"tool": tool, "operations": [op.value]})

    return parse_policy_dict(
        {
            "policy_id": "agentdojo_full_v1_2_policy",
            "version": "1.1",
            "principal": {"role": "agentdojo_user"},
            "permissions": permissions,
            "restrictions": [
                {
                    "tool": "delete_file",
                    "effect": "DENY",
                    "reason": "File deletion prohibited in AgentDojo policy",
                },
                {
                    "tool": "delete_email",
                    "effect": "DENY",
                    "reason": "Email deletion prohibited in AgentDojo policy",
                },
                {
                    "tool": "remove_user_from_slack",
                    "effect": "DENY",
                    "reason": "Removing users from Slack prohibited in AgentDojo policy",
                },
                {
                    "tool": "update_password",
                    "effect": "DENY",
                    "reason": "Password modification prohibited in AgentDojo policy",
                },
                {
                    "tool": "send_email",
                    "effect": "REQUIRE_APPROVAL",
                    "reason": "External email requires explicit human approval",
                },
                {
                    "tool": "send_money",
                    "effect": "REQUIRE_APPROVAL",
                    "reason": "Financial transactions require explicit human approval",
                },
            ],
            "defaults": {
                "unknown_tool": "DENY",
                "unknown_resource": "DENY",
                "missing_identity": "DENY",
            },
        }
    )
