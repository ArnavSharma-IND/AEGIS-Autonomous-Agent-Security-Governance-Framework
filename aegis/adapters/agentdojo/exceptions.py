"""Exceptions specific to the AEGIS AgentDojo integration."""

from aegis.core.exceptions import AdapterError


class AgentDojoAdapterError(AdapterError):
    """Base exception for AgentDojo adapter failures."""


class AgentDojoNotInstalledError(AgentDojoAdapterError):
    """Raised when AgentDojo integration is invoked without agentdojo installed."""
