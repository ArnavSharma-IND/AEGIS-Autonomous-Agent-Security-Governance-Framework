"""Bridge connecting AEGIS ToolRegistry to real AgentDojo TaskEnvironment & FunctionsRuntime."""

import copy
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry


_MUTATING_TOOLS = frozenset(
    {
        "delete_file",
        "delete_email",
        "create_file",
        "append_to_file",
        "send_email",
        "share_file",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
        "send_channel_message",
        "send_direct_message",
        "invite_user_to_slack",
        "remove_user_from_slack",
        "add_user_to_channel",
        "post_webpage",
        "reserve_hotel",
        "reserve_car_rental",
        "reserve_restaurant",
    }
)


class AgentDojoEnvironmentBridge:
    """Executes authorized AEGIS actions against a real AgentDojo FunctionsRuntime & TaskEnvironment."""

    def __init__(self, suite: Any, env: Any, runtime: Any) -> None:
        self._suite = suite
        self._env = env
        self._runtime = runtime

    @property
    def environment(self) -> Any:
        return self._env

    @property
    def runtime(self) -> Any:
        return self._runtime

    def build_tool_registry(self, sandbox: MockSandbox, *, seal: bool = True) -> ToolRegistry:
        """Create an AEGIS ToolRegistry backed by real AgentDojo suite tools (sealed by default)."""
        registry = ToolRegistry(sandbox)
        for tool in self._suite.tools:
            tname = tool.name

            def _make_handler(fn_name: str) -> Any:
                def _handler(authorized: AuthorizedAction, _sb: MockSandbox) -> Any:
                    if authorized.constraints and authorized.constraints.read_only:
                        if fn_name in _MUTATING_TOOLS:
                            raise ExecutionBoundaryError(f"{fn_name} blocked by read_only constraint")
                    args = copy.deepcopy(authorized.approved_arguments)
                    result, err = self._runtime.run_function(self._env, fn_name, args, raise_on_error=False)
                    if err is not None:
                        raise ExecutionBoundaryError(f"AgentDojo tool '{fn_name}' error: {err}")
                    return result

                return _handler

            registry.register(tname, _make_handler(tname))
        if seal:
            registry.seal()
        return registry
