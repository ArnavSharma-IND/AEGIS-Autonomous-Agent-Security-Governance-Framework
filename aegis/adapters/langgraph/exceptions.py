"""Exceptions specific to the AEGIS LangGraph adapter."""

from aegis.core.exceptions import AdapterError


class LangGraphAdapterError(AdapterError):
    """Base exception for LangGraph adapter failures."""


class LangGraphNotInstalledError(LangGraphAdapterError):
    """Raised when LangGraph integration is invoked without langgraph installed."""
