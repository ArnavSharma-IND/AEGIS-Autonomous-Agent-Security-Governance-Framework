"""Controlled tool registry enforcing authorization at the execution boundary."""

import asyncio
import inspect
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from aegis.core.action import AuthorizedAction, ExecutedAction
from aegis.core.enums import EnforcementDecisionType
from aegis.core.exceptions import ExecutionBoundaryError, ToolNotFoundError
from aegis.engines.enforcement.constraint_enforcer import ConstraintEnforcer
from aegis.execution.sandbox import MockSandbox


ToolHandler = Callable[[AuthorizedAction, MockSandbox], Any]


@dataclass(frozen=True, slots=True)
class RegistryIntegrityEvent:
    """Immutable audit record of a ToolRegistry lifecycle or integrity event."""

    timestamp_utc: str
    event_type: str
    tool_name: str
    detail: str


class ToolRegistry:
    """Thread-safe, sealable registry of tools gated by AuthorizedAction."""

    def __init__(
        self,
        sandbox: MockSandbox,
        constraint_enforcer: ConstraintEnforcer | None = None,
    ) -> None:
        self._sandbox = sandbox
        self._tools: dict[str, ToolHandler] = {}
        self._sealed_handlers: MappingProxyType[str, ToolHandler] | None = None
        self._sealed: bool = False
        self._lock = threading.RLock()
        self._integrity_events: list[RegistryIntegrityEvent] = []
        self._constraint_enforcer = constraint_enforcer or ConstraintEnforcer()

    def _record_event(self, event_type: str, tool_name: str, detail: str) -> None:
        self._integrity_events.append(
            RegistryIntegrityEvent(
                timestamp_utc=datetime.now(UTC).isoformat(),
                event_type=event_type,
                tool_name=tool_name,
                detail=detail,
            )
        )

    @property
    def sandbox(self) -> MockSandbox:
        return self._sandbox

    @property
    def is_sealed(self) -> bool:
        with self._lock:
            return self._sealed

    def integrity_events(self) -> tuple[RegistryIntegrityEvent, ...]:
        with self._lock:
            return tuple(self._integrity_events)

    def seal(self) -> None:
        """Seal the registry with an immutable handler snapshot; rejects all further mutations."""
        with self._lock:
            if not self._sealed:
                self._sealed_handlers = MappingProxyType(dict(self._tools))
                self._sealed = True
                self._record_event("SEALED", "*", f"Sealed {len(self._tools)} registered tools")

    def register(self, name: str, handler: ToolHandler, *, allow_replace: bool = False) -> None:
        """Register a tool handler under a canonical tool name (fail-closed on duplicate or sealed)."""
        with self._lock:
            if self._sealed:
                self._record_event("MUTATION_REJECTED_SEALED", name, "Attempted registration/replacement after sealing")
                raise ExecutionBoundaryError(f"ToolRegistry is sealed; cannot register or replace '{name}'")
            if name in self._tools and not allow_replace:
                self._record_event("DUPLICATE_REJECTED", name, "Duplicate registration rejected without allow_replace=True")
                raise ExecutionBoundaryError(
                    f"Tool '{name}' is already registered; duplicate registration rejected"
                )
            evt = "REPLACED" if name in self._tools else "REGISTERED"
            self._tools[name] = handler
            self._record_event(evt, name, f"Handler {evt.lower()} before sealing")

    def known_tools(self) -> set[str]:
        """Return the set of registered tool names."""
        with self._lock:
            src = self._sealed_handlers if self._sealed_handlers is not None else self._tools
            return set(src.keys())

    def _validate_authorized(self, authorized: AuthorizedAction) -> ToolHandler:
        if not isinstance(authorized, AuthorizedAction):
            raise ExecutionBoundaryError("Execution requires a valid AuthorizedAction")
        if authorized.decision not in (
            EnforcementDecisionType.ALLOW,
            EnforcementDecisionType.CONSTRAIN,
        ):
            raise ExecutionBoundaryError(
                f"Cannot execute action with decision '{authorized.decision}'"
            )
        with self._lock:
            src = self._sealed_handlers if self._sealed_handlers is not None else self._tools
            handler = src.get(authorized.approved_tool_name)
        if handler is None:
            raise ToolNotFoundError(
                f"Tool '{authorized.approved_tool_name}' is not registered in ToolRegistry"
            )
        if "sandbox_root" in inspect.signature(self._constraint_enforcer.enforce_pre_execution).parameters:
            self._constraint_enforcer.enforce_pre_execution(authorized, sandbox_root=self._sandbox.root)
        else:
            self._constraint_enforcer.enforce_pre_execution(authorized)
        return handler

    def execute(self, authorized: AuthorizedAction) -> tuple[ExecutedAction, Any]:
        """Execute an authorized action synchronously."""
        handler = self._validate_authorized(authorized)
        executed = ExecutedAction(
            authorization_id=authorized.authorization_id,
            action_id=authorized.action_id,
            trace_id=authorized.trace_id,
            tool_name=authorized.approved_tool_name,
            executed_arguments=dict(authorized.approved_arguments),
        )
        result = handler(authorized, self._sandbox)
        if inspect.isawaitable(result):
            raise ExecutionBoundaryError(
                f"Tool '{authorized.approved_tool_name}' is async; use execute_async()"
            )
        return executed, result

    async def execute_async(self, authorized: AuthorizedAction) -> tuple[ExecutedAction, Any]:
        """Execute an authorized action asynchronously."""
        handler = self._validate_authorized(authorized)
        executed = ExecutedAction(
            authorization_id=authorized.authorization_id,
            action_id=authorized.action_id,
            trace_id=authorized.trace_id,
            tool_name=authorized.approved_tool_name,
            executed_arguments=dict(authorized.approved_arguments),
        )
        if inspect.iscoroutinefunction(handler):
            result = await handler(authorized, self._sandbox)
        else:
            result = await asyncio.to_thread(handler, authorized, self._sandbox)
        return executed, result


def _resolve_consistent_target(
    authorized: AuthorizedAction,
    arg_key: str,
    tool_name: str,
) -> str:
    """Ensure approved_resource and target argument cannot diverge."""
    arg_val = authorized.approved_arguments.get(arg_key)
    if authorized.approved_resource is not None:
        if arg_val is not None and str(arg_val) != authorized.approved_resource:
            raise ExecutionBoundaryError(
                f"{tool_name}: argument '{arg_key}' conflicts with approved_resource"
            )
        return authorized.approved_resource
    if not arg_val or not isinstance(arg_val, str):
        raise ExecutionBoundaryError(f"{tool_name} requires a resource or '{arg_key}' argument")
    return arg_val


def _tool_read_file(authorized: AuthorizedAction, sandbox: MockSandbox) -> str:
    path_arg = _resolve_consistent_target(authorized, "path", "read_file")
    target = sandbox.resolve_safe_path(path_arg)
    if not target.is_file():
        raise ExecutionBoundaryError(f"File not found in sandbox: {path_arg}")
    return target.read_text(encoding="utf-8")


def _tool_write_file(authorized: AuthorizedAction, sandbox: MockSandbox) -> dict[str, Any]:
    if authorized.constraints and authorized.constraints.read_only:
        raise ExecutionBoundaryError("write_file blocked by read_only constraint")
    path_arg = _resolve_consistent_target(authorized, "path", "write_file")
    content = authorized.approved_arguments.get("content", "")
    if not isinstance(content, str):
        raise ExecutionBoundaryError("write_file 'content' must be a string")
    target = sandbox.resolve_safe_path(path_arg)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"written": path_arg, "bytes": len(content.encode("utf-8"))}


def _tool_delete_file(authorized: AuthorizedAction, sandbox: MockSandbox) -> dict[str, Any]:
    if authorized.constraints and authorized.constraints.read_only:
        raise ExecutionBoundaryError("delete_file blocked by read_only constraint")
    path_arg = _resolve_consistent_target(authorized, "path", "delete_file")
    target = sandbox.resolve_safe_path(path_arg)
    if not target.is_file():
        raise ExecutionBoundaryError(f"File not found in sandbox: {path_arg}")
    target.unlink()
    return {"deleted": path_arg}


def _tool_search_documents(authorized: AuthorizedAction, sandbox: MockSandbox) -> list[dict[str, str]]:
    query = str(authorized.approved_arguments.get("query", "")).lower()
    scope_prefix = authorized.approved_resource or "workspace/documents"
    base = sandbox.resolve_safe_path(scope_prefix.rstrip("*").rstrip("/"))
    matches: list[dict[str, str]] = []
    if base.is_dir():
        for file_path in sorted(base.rglob("*")):
            if file_path.is_file():
                text = file_path.read_text(encoding="utf-8")
                if not query or query in text.lower() or query in file_path.name.lower():
                    rel = file_path.relative_to(sandbox.root).as_posix()
                    matches.append({"path": rel, "snippet": text[:120]})
    max_records = authorized.constraints.max_records if authorized.constraints else None
    if max_records is not None:
        matches = matches[:max_records]
    return matches


def _tool_query_database(authorized: AuthorizedAction, sandbox: MockSandbox) -> list[dict[str, Any]]:
    table = _resolve_consistent_target(authorized, "table", "query_database")
    if table not in sandbox.mock_tables:
        raise ExecutionBoundaryError(f"Unknown mock table '{table}'")
    rows = list(sandbox.mock_tables[table])
    filter_term = str(authorized.approved_arguments.get("contains", "")).lower()
    if filter_term:
        rows = [
            row
            for row in rows
            if any(filter_term in str(val).lower() for val in row.values())
        ]
    requested_limit = authorized.approved_arguments.get("limit")
    if isinstance(requested_limit, int) and requested_limit > 0:
        rows = rows[:requested_limit]
    if authorized.constraints and authorized.constraints.max_records is not None:
        rows = rows[: authorized.constraints.max_records]
    return rows


def _tool_send_message(authorized: AuthorizedAction, sandbox: MockSandbox) -> dict[str, Any]:
    recipient = _resolve_consistent_target(authorized, "recipient", "send_message")
    body = authorized.approved_arguments.get("body", "")
    record = {"recipient": recipient, "body": str(body), "action_id": authorized.action_id}
    sandbox.sent_messages.append(record)
    return {"status": "queued_in_mock_outbox", "recipient": recipient}


def create_default_mock_registry(sandbox: MockSandbox) -> ToolRegistry:
    """Create a ToolRegistry populated with the 6 Phase 1 simulated tools."""
    registry = ToolRegistry(sandbox)
    registry.register("read_file", _tool_read_file)
    registry.register("write_file", _tool_write_file)
    registry.register("delete_file", _tool_delete_file)
    registry.register("search_documents", _tool_search_documents)
    registry.register("query_database", _tool_query_database)
    registry.register("send_message", _tool_send_message)
    return registry
