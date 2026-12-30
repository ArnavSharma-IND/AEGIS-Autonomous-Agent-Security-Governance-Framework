"""Exceptions specific to the AEGIS Microsoft AutoGen adapter."""

from aegis.core.exceptions import AdapterError


class AutoGenAdapterError(AdapterError):
    """Base exception for AutoGen adapter failures."""


class AutoGenNotInstalledError(AutoGenAdapterError):
    """Raised when AutoGen integration is invoked without autogen-core/autogen-agentchat."""
