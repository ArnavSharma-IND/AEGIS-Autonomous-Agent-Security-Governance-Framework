"""Exceptions specific to the AEGIS CrewAI adapter."""

from aegis.core.exceptions import AdapterError


class CrewAIAdapterError(AdapterError):
    """Base exception for CrewAI adapter failures."""


class CrewAINotInstalledError(CrewAIAdapterError):
    """Raised when CrewAI integration is invoked without crewai installed."""
