"""Execution dispatcher bridging AuthorizedActions to ToolRegistry and ExecutionVerifier."""

from aegis.core.action import AuthorizedAction, ExecutedAction, ExecutionResult
from aegis.core.enums import ExecutionStatus
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier


class ActionDispatcher:
    """Dispatches AuthorizedActions to the controlled execution boundary."""

    def __init__(
        self,
        registry: ToolRegistry,
        verifier: ExecutionVerifier | None = None,
    ) -> None:
        self._registry = registry
        self._verifier = verifier or ExecutionVerifier()

    def dispatch(self, authorized: AuthorizedAction) -> tuple[ExecutedAction, ExecutionResult]:
        """Execute synchronously and verify the outcome."""
        executed, output = self._registry.execute(authorized)
        verified, notes = self._verifier.verify(authorized, executed, output)
        status = ExecutionStatus.EXECUTED if verified else ExecutionStatus.BLOCKED
        result = ExecutionResult(
            execution_id=executed.execution_id,
            authorization_id=authorized.authorization_id,
            action_id=authorized.action_id,
            trace_id=authorized.trace_id,
            status=status,
            output=output if verified else None,
            error=None if verified else notes,
            verified=verified,
            verification_notes=notes,
        )
        return executed, result

    async def dispatch_async(
        self, authorized: AuthorizedAction
    ) -> tuple[ExecutedAction, ExecutionResult]:
        """Execute asynchronously and verify the outcome."""
        executed, output = await self._registry.execute_async(authorized)
        verified, notes = self._verifier.verify(authorized, executed, output)
        status = ExecutionStatus.EXECUTED if verified else ExecutionStatus.BLOCKED
        result = ExecutionResult(
            execution_id=executed.execution_id,
            authorization_id=authorized.authorization_id,
            action_id=authorized.action_id,
            trace_id=authorized.trace_id,
            status=status,
            output=output if verified else None,
            error=None if verified else notes,
            verified=verified,
            verification_notes=notes,
        )
        return executed, result
