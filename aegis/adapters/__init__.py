"""AEGIS framework adapters."""

from aegis.adapters.base import BaseAgentAdapter
from aegis.adapters.contracts import (
    AdapterContext,
    AdapterLifecycleEvent,
    AdapterLifecycleEventType,
    AdapterMetadata,
)
from aegis.adapters.custom import CustomAgentAdapter, CustomToolCall

__all__ = [
    "AdapterContext",
    "AdapterLifecycleEvent",
    "AdapterLifecycleEventType",
    "AdapterMetadata",
    "BaseAgentAdapter",
    "CustomAgentAdapter",
    "CustomToolCall",
]
