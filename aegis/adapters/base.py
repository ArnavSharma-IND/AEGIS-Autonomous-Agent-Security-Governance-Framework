"""Base adapter abstraction for framework-independent action normalization.

Adapters translate framework-specific tool requests into canonical ActionEnvelopes
and delegate all authorization and execution to the AEGIS gateway.
Adapters MUST NOT contain security policy logic or invoke tools directly.
"""

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from aegis.adapters.contracts import (
    AdapterLifecycleEvent,
    AdapterLifecycleEventType,
    AdapterMetadata,
)
from aegis.core.action import ActionEnvelope, ExecutionResult
from aegis.core.enums import FrameworkType
from aegis.core.exceptions import AdapterError, ApprovalRequiredError, AegisError
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord

if TYPE_CHECKING:
    from aegis.gateway.interceptor import CanonicalActionGateway


class BaseAgentAdapter(ABC):
    """Abstract base class for all agent framework adapters."""

    framework: FrameworkType
    framework_version: str = "native"
    adapter_name: str = "base_adapter"
    adapter_version: str = "0.1.0"

    def __init__(self, gateway: "CanonicalActionGateway") -> None:
        if gateway is None:
            raise AdapterError("Adapter requires a valid CanonicalActionGateway instance")
        self._gateway = gateway
        self._lifecycle_events: list[AdapterLifecycleEvent] = []

    def metadata(self) -> AdapterMetadata:
        """Return immutable adapter identification metadata."""
        return AdapterMetadata(
            framework=self.framework,
            framework_version=self.framework_version,
            adapter_name=self.adapter_name,
            adapter_version=self.adapter_version,
        )

    def lifecycle_events(self) -> list[AdapterLifecycleEvent]:
        """Return recorded lifecycle events for this adapter instance."""
        return list(self._lifecycle_events)

    def _emit_lifecycle(
        self,
        event_type: AdapterLifecycleEventType,
        *,
        agent_id: str,
        session_id: str,
        trace_id: str,
        execution_id: str,
        action_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self._lifecycle_events.append(
            AdapterLifecycleEvent(
                event_type=event_type,
                framework=self.framework,
                adapter_name=self.adapter_name,
                adapter_version=self.adapter_version,
                agent_id=agent_id,
                session_id=session_id,
                trace_id=trace_id,
                execution_id=execution_id,
                action_id=action_id,
                details=details or {},
            )
        )

    @abstractmethod
    def normalize(
        self,
        raw_request: Any,
        *,
        agent_id: str,
        principal_id: str,
        principal_role: str = "default",
        auth_token: str | None = None,
        session_id: str = "default-session",
        trace_id: str = "default-trace",
        provenance: ProvenanceRecord | None = None,
        delegation_chain: list[DelegationHop] | None = None,
    ) -> ActionEnvelope:
        """Convert a framework-specific tool request into a canonical ActionEnvelope."""

    @abstractmethod
    def format_response(self, result: ExecutionResult) -> Any:
        """Convert an ExecutionResult into the calling framework's expected format."""

    def execute(
        self,
        raw_request: Any,
        *,
        agent_id: str,
        principal_id: str,
        principal_role: str = "default",
        auth_token: str | None = None,
        session_id: str = "default-session",
        trace_id: str = "default-trace",
        provenance: ProvenanceRecord | None = None,
        delegation_chain: list[DelegationHop] | None = None,
        approval_id: str | None = None,
    ) -> Any:
        """Normalize a request, submit it to the gateway, and return a formatted result."""
        exec_id = str(uuid4())
        envelope = self.normalize(
            raw_request,
            agent_id=agent_id,
            principal_id=principal_id,
            principal_role=principal_role,
            auth_token=auth_token,
            session_id=session_id,
            trace_id=trace_id,
            provenance=provenance,
            delegation_chain=delegation_chain,
        )
        self._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_INVOCATION_REQUESTED,
            agent_id=agent_id,
            session_id=session_id,
            trace_id=trace_id,
            execution_id=exec_id,
            action_id=envelope.action_id,
        )
        try:
            result = self._gateway.process_action(envelope, approval_id=approval_id)
        except ApprovalRequiredError:
            self._emit_lifecycle(
                AdapterLifecycleEventType.APPROVAL_REQUIRED,
                agent_id=agent_id,
                session_id=session_id,
                trace_id=trace_id,
                execution_id=exec_id,
                action_id=envelope.action_id,
            )
            raise
        except AegisError as exc:
            self._emit_lifecycle(
                AdapterLifecycleEventType.TOOL_INVOCATION_DENIED,
                agent_id=agent_id,
                session_id=session_id,
                trace_id=trace_id,
                execution_id=exec_id,
                action_id=envelope.action_id,
                details={"error_type": type(exc).__name__},
            )
            raise
        self._emit_lifecycle(
            AdapterLifecycleEventType.TOOL_EXECUTION_COMPLETED,
            agent_id=agent_id,
            session_id=session_id,
            trace_id=trace_id,
            execution_id=exec_id,
            action_id=envelope.action_id,
        )
        return self.format_response(result)

    async def execute_async(
        self,
        raw_request: Any,
        *,
        agent_id: str,
        principal_id: str,
        principal_role: str = "default",
        auth_token: str | None = None,
        session_id: str = "default-session",
        trace_id: str = "default-trace",
        provenance: ProvenanceRecord | None = None,
        delegation_chain: list[DelegationHop] | None = None,
        approval_id: str | None = None,
    ) -> Any:
        """Async variant: normalize, submit to the gateway, and return a formatted result."""
        envelope = self.normalize(
            raw_request,
            agent_id=agent_id,
            principal_id=principal_id,
            principal_role=principal_role,
            auth_token=auth_token,
            session_id=session_id,
            trace_id=trace_id,
            provenance=provenance,
            delegation_chain=delegation_chain,
        )
        result = await self._gateway.process_action_async(envelope, approval_id=approval_id)
        return self.format_response(result)
