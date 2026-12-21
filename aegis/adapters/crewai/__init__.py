"""AEGIS CrewAI runtime security adapter (optional dependency)."""

from aegis.adapters.crewai.adapter import CrewAIAdapter
from aegis.adapters.crewai.exceptions import (
    CrewAIAdapterError,
    CrewAINotInstalledError,
)
from aegis.adapters.crewai.tool_wrapper import (
    create_aegis_before_tool_call_hook,
    create_aegis_crewai_tool,
)

__all__ = [
    "CrewAIAdapter",
    "CrewAIAdapterError",
    "CrewAINotInstalledError",
    "create_aegis_before_tool_call_hook",
    "create_aegis_crewai_tool",
]
