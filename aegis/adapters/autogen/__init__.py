"""AEGIS Microsoft AutoGen runtime security adapter (optional dependency)."""

from aegis.adapters.autogen.adapter import AutoGenAdapter
from aegis.adapters.autogen.context import build_handoff_context, conservative_autogen_provenance
from aegis.adapters.autogen.exceptions import (
    AutoGenAdapterError,
    AutoGenNotInstalledError,
)
from aegis.adapters.autogen.tool_wrapper import create_aegis_autogen_tool

__all__ = [
    "AutoGenAdapter",
    "AutoGenAdapterError",
    "AutoGenNotInstalledError",
    "build_handoff_context",
    "conservative_autogen_provenance",
    "create_aegis_autogen_tool",
]
