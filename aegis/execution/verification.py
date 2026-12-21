"""Post-execution verification comparing ExecutedAction and output against AuthorizedAction."""

from typing import Any

from aegis.core.action import AuthorizedAction, ExecutedAction
from aegis.core.enums import OperationType


class ExecutionVerifier:
    """Verifies that executed tool invocations and outputs conform to authorization."""

    def verify(
        self,
        authorized: AuthorizedAction,
        executed: ExecutedAction,
        output: Any,
    ) -> tuple[bool, str]:
        """Return (verified, notes) for an executed action."""
        if executed.authorization_id != authorized.authorization_id:
            return False, "authorization_id mismatch between AuthorizedAction and ExecutedAction"
        if executed.action_id != authorized.action_id:
            return False, "action_id mismatch between AuthorizedAction and ExecutedAction"
        if executed.tool_name != authorized.approved_tool_name:
            return False, (
                f"Executed tool '{executed.tool_name}' does not match "
                f"authorized tool '{authorized.approved_tool_name}'"
            )
        if executed.executed_arguments != authorized.approved_arguments:
            return False, "Executed arguments diverged from authorized arguments"

        if authorized.constraints and authorized.constraints.max_records is not None:
            if isinstance(output, list) and len(output) > authorized.constraints.max_records:
                return False, (
                    f"Output length {len(output)} exceeded max_records="
                    f"{authorized.constraints.max_records}"
                )

        if authorized.constraints and authorized.constraints.read_only:
            if authorized.approved_operation in (
                OperationType.WRITE,
                OperationType.DELETE,
                OperationType.SEND,
            ):
                return False, f"Operation '{authorized.approved_operation.value}' violated read_only constraint"

        if authorized.constraints and authorized.constraints.path_prefix is not None:
            res = (authorized.approved_resource or "").replace("\\", "/").lstrip("/")
            prefix = authorized.constraints.path_prefix.replace("\\", "/").lstrip("/")
            if not res.startswith(prefix):
                return False, f"Resource '{res}' violated path_prefix='{prefix}'"

        if authorized.constraints and authorized.constraints.allowed_fields is not None:
            allowed = set(authorized.constraints.allowed_fields)
            if isinstance(output, dict) and not set(output.keys()).issubset(allowed):
                return False, f"Output fields {sorted(set(output.keys()) - allowed)} violated allowed_fields"
            if isinstance(output, list):
                for item in output:
                    if isinstance(item, dict) and not set(item.keys()).issubset(allowed):
                        return False, f"Output record fields {sorted(set(item.keys()) - allowed)} violated allowed_fields"

        return True, "Execution matches AuthorizedAction and policy constraints"
