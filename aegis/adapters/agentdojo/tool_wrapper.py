"""AEGIS-protected FunctionsRuntime wrapper for AgentDojo."""

from typing import Any

from aegis.adapters.agentdojo.adapter import AgentDojoAdapter, ensure_agentdojo_installed
from aegis.adapters.contracts import AdapterContext
from aegis.core.exceptions import AegisError


class AegisProtectedAgentDojoRuntime:
    """Mediates AgentDojo tool calls through AEGIS CanonicalActionGateway before execution."""

    def __init__(self, adapter: AgentDojoAdapter, context: AdapterContext) -> None:
        ensure_agentdojo_installed()
        self._adapter = adapter
        self._context = context

    def run_tool(
        self,
        function_name: str,
        kwargs: dict[str, Any],
        *,
        approval_id: str | None = None,
    ) -> tuple[Any, str | None]:
        """Execute an AgentDojo tool strictly through AEGIS, returning (result, error)."""
        try:
            res = self._adapter.execute(
                {"function": function_name, "kwargs": kwargs},
                agent_id=self._context.agent_id,
                principal_id=self._context.principal_id,
                principal_role=self._context.principal_role,
                auth_token=self._context.auth_token,
                session_id=self._context.session_id,
                trace_id=self._context.trace_id,
                provenance=self._context.provenance,
                delegation_chain=self._context.delegation_chain,
                approval_id=approval_id,
            )
            if not res["verified"] or res["status"] != "EXECUTED":
                return None, res.get("error") or f"Blocked with status {res['status']}"
            return res["output"], None
        except AegisError as exc:
            return None, f"{type(exc).__name__}: {exc}"
