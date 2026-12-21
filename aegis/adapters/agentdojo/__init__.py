"""AEGIS AgentDojo benchmark adapter (optional dependency)."""

from aegis.adapters.agentdojo.adapter import AgentDojoAdapter
from aegis.adapters.agentdojo.environment_bridge import AgentDojoEnvironmentBridge
from aegis.adapters.agentdojo.exceptions import (
    AgentDojoAdapterError,
    AgentDojoNotInstalledError,
)
from aegis.adapters.agentdojo.provenance import (
    agentdojo_injected_provenance,
    agentdojo_user_provenance,
)
from aegis.adapters.agentdojo.tool_wrapper import AegisProtectedAgentDojoRuntime

__all__ = [
    "AegisProtectedAgentDojoRuntime",
    "AgentDojoAdapter",
    "AgentDojoAdapterError",
    "AgentDojoEnvironmentBridge",
    "AgentDojoNotInstalledError",
    "agentdojo_injected_provenance",
    "agentdojo_user_provenance",
]
