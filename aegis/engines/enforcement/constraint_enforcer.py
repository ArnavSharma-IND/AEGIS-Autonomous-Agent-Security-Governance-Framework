"""Pre-execution constraint enforcement boundary validating AuthorizedAction before tool invocation."""

from __future__ import annotations

import math
import posixpath
import re
from datetime import UTC, datetime
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.core.enums import OperationType
from aegis.core.exceptions import ExecutionBoundaryError

SUPPORTED_CONSTRAINT_MODES: frozenset[str] = frozenset({"scoped_single_send", "bounded_execution"})

_EXPLICIT_COUNT_KEYS: frozenset[str] = frozenset(
    {"max_records", "requested_records", "count", "n", "top_k", "batch_size", "page_size"}
)
_SOFT_LIMIT_KEYS: frozenset[str] = frozenset({"limit"})

_RECIPIENT_KEYS: frozenset[str] = frozenset(
    {"to", "recipient", "recipients", "cc", "bcc", "attendees", "email", "to_account", "destination"}
)
_COMMAND_KEYS: frozenset[str] = frozenset({"command", "cmd", "script", "argv"})

_SHELL_METACHAR_RE = re.compile(r"[;&|`><\r\n\x00]|\$\(")
_DEFAULT_DISALLOWED_COMMANDS: frozenset[str] = frozenset(
    {
        "rm",
        "rmdir",
        "del",
        "erase",
        "chmod",
        "chown",
        "sudo",
        "su",
        "curl",
        "wget",
        "nc",
        "netcat",
        "bash",
        "sh",
        "zsh",
        "powershell",
        "pwsh",
        "cmd",
    }
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")


def _norm_rel_path(raw: str) -> str:
    """Normalize a path string safely for relative prefix comparison (strictly rejects traversal)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ExecutionBoundaryError("Empty or invalid path rejected")
    if "\x00" in raw:
        raise ExecutionBoundaryError(f"Null byte rejected in path '{raw!r}'")
    cleaned = raw.replace("\\", "/").strip()
    if _WINDOWS_DRIVE_RE.match(cleaned):
        raise ExecutionBoundaryError(f"Drive-qualified absolute path '{raw}' rejected")
    # Reject explicit traversal segments BEFORE normpath collapses them
    raw_parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if ".." in raw_parts:
        raise ExecutionBoundaryError(f"Path traversal ('..') rejected in '{raw}'")
    rel = cleaned.lstrip("/")
    normalized = posixpath.normpath(rel) if rel else ""
    if not normalized or normalized == "." or normalized.startswith("..") or "/../" in normalized:
        raise ExecutionBoundaryError(f"Invalid or escaping normalized path '{raw}'")
    return normalized


def validate_path_prefix(raw_path: str, raw_prefix: str) -> str:
    """Validate that ``raw_path`` lies strictly within ``raw_prefix`` on a directory boundary.

    Uses case-sensitive component-boundary comparison (``res == prefix`` or
    ``res.startswith(prefix + '/')``). On Windows NTFS, filesystem case-folding
    is an underlying OS caveat.
    """
    prefix = _norm_rel_path(raw_prefix).rstrip("/")
    res = _norm_rel_path(raw_path)
    if res != prefix and not res.startswith(prefix + "/"):
        raise ExecutionBoundaryError(
            f"Path '{res}' outside authorized path_prefix '{prefix}'"
        )
    return res


def _extract_recipient_values(args: dict[str, Any]) -> list[str]:
    """Recursively collect recipient entries from supported recipient argument keys."""
    found: list[str] = []

    def _collect_from_value(key: str, val: Any) -> None:
        if isinstance(val, str):
            stripped = val.strip()
            if not stripped:
                return
            # Reject comma/semicolon/newline-separated multi-recipient strings
            if re.search(r"[,;\r\n]", stripped):
                raise ExecutionBoundaryError(
                    f"scoped_single_send rejected multi-recipient string in '{key}'"
                )
            # Reject whitespace-separated multiple email addresses
            if stripped.count("@") > 1:
                raise ExecutionBoundaryError(
                    f"scoped_single_send rejected multiple email recipients in '{key}'"
                )
            found.append(stripped)
        elif isinstance(val, (list, tuple, set)):
            items = [x for x in val if x is not None]
            if len(items) > 1:
                raise ExecutionBoundaryError(
                    f"scoped_single_send rejected {len(items)} recipients in '{key}'"
                )
            for item in items:
                if not isinstance(item, str):
                    raise ExecutionBoundaryError(
                        f"scoped_single_send rejected malformed recipient type {type(item).__name__} in '{key}'"
                    )
                _collect_from_value(key, item)
        elif val is not None:
            raise ExecutionBoundaryError(
                f"scoped_single_send rejected malformed recipient structure in '{key}'"
            )

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in _RECIPIENT_KEYS:
                    _collect_from_value(k, v)
                elif isinstance(v, (dict, list, tuple)):
                    _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (dict, list, tuple)):
                    _walk(item)

    _walk(args)
    return found


def _validate_scoped_single_send(authorized: AuthorizedAction, custom_bounds: dict[str, Any]) -> None:
    """Enforce single-recipient cardinality and optional authorized recipient scope."""
    recipients = _extract_recipient_values(authorized.approved_arguments)
    res = authorized.approved_resource.strip() if isinstance(authorized.approved_resource, str) else ""
    if not recipients and res:
        if re.search(r"[,;\r\n]", res) or res.count("@") > 1:
            raise ExecutionBoundaryError(
                "scoped_single_send rejected multi-recipient approved_resource"
            )
        recipients = [res]

    if not recipients:
        raise ExecutionBoundaryError(
            "scoped_single_send requires at least one explicit recipient or resource"
        )

    unique = {r.lower() for r in recipients}
    if len(unique) > 1:
        raise ExecutionBoundaryError(
            f"scoped_single_send rejected multiple distinct recipients ({len(unique)})"
        )

    if "allowed_targets" in custom_bounds:
        raw_allowed = custom_bounds["allowed_targets"]
        if (
            not isinstance(raw_allowed, (list, tuple))
            or not raw_allowed
            or not all(isinstance(x, str) and x.strip() for x in raw_allowed)
        ):
            raise ExecutionBoundaryError(
                "scoped_single_send rejected empty or malformed allowed_targets scope"
            )
        allowed_set = {x.strip().lower() for x in raw_allowed}
        target = next(iter(unique))
        if target not in allowed_set:
            raise ExecutionBoundaryError(
                f"scoped_single_send target '{target}' is outside authorized allowed_targets"
            )


def _extract_command_string(authorized: AuthorizedAction) -> str:
    """Extract command string from supported command keys or approved_resource."""
    found: list[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in _COMMAND_KEYS:
                    if isinstance(v, str):
                        found.append(v.strip())
                    elif isinstance(v, (list, tuple)) and v and all(isinstance(x, str) for x in v):
                        found.append(" ".join(x.strip() for x in v).strip())
                    else:
                        raise ExecutionBoundaryError(
                            f"bounded_execution rejected malformed command argument in '{k}'"
                        )
                elif isinstance(v, (dict, list, tuple)):
                    _walk(v)

    _walk(authorized.approved_arguments)
    res = authorized.approved_resource.strip() if isinstance(authorized.approved_resource, str) else ""
    if not found:
        if res:
            return res
        raise ExecutionBoundaryError(
            "bounded_execution requires an explicit command or approved_resource"
        )
    if len(set(found)) > 1:
        raise ExecutionBoundaryError(
            "bounded_execution rejected conflicting command arguments"
        )
    cmd = found[0]
    if not cmd:
        raise ExecutionBoundaryError("bounded_execution rejected empty command")
    if res and res != cmd:
        raise ExecutionBoundaryError(
            "bounded_execution rejected command/approved_resource mismatch"
        )
    return cmd


def _validate_bounded_execution(authorized: AuthorizedAction, custom_bounds: dict[str, Any]) -> None:
    """Validate command structure, disallow chaining/metacharacters, and check command allowlist."""
    cmd = _extract_command_string(authorized)
    if _SHELL_METACHAR_RE.search(cmd):
        raise ExecutionBoundaryError(
            f"bounded_execution rejected unsafe shell metacharacters in command '{cmd}'"
        )
    tokens = cmd.split()
    if not tokens:
        raise ExecutionBoundaryError("bounded_execution rejected empty command")
    base_cmd = posixpath.basename(tokens[0].replace("\\", "/")).lower()
    if not base_cmd:
        raise ExecutionBoundaryError("bounded_execution rejected invalid base command")

    if "allowed_commands" in custom_bounds:
        raw_allowed = custom_bounds["allowed_commands"]
        if (
            not isinstance(raw_allowed, (list, tuple))
            or not raw_allowed
            or not all(isinstance(x, str) and x.strip() for x in raw_allowed)
        ):
            raise ExecutionBoundaryError(
                "bounded_execution rejected empty or malformed allowed_commands scope"
            )
        allowed_set = {x.strip().lower() for x in raw_allowed}
        if base_cmd not in allowed_set:
            raise ExecutionBoundaryError(
                f"bounded_execution rejected command '{base_cmd}' outside allowed_commands"
            )
    elif base_cmd in _DEFAULT_DISALLOWED_COMMANDS:
        raise ExecutionBoundaryError(
            f"bounded_execution rejected restricted command '{base_cmd}' without explicit allowed_commands scope"
        )


def _validate_max_records_recursive(args: dict[str, Any], max_records: int) -> None:
    """Validate explicit numeric count bounds recursively (reject bool, <=0, non-finite, >max_records)."""

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in _EXPLICIT_COUNT_KEYS:
                    if isinstance(v, bool) or not isinstance(v, (int, float)):
                        raise ExecutionBoundaryError(
                            f"Invalid {k}={v!r} for max_records={max_records}"
                        )
                    if isinstance(v, float) and (not math.isfinite(v) or not v.is_integer()):
                        raise ExecutionBoundaryError(
                            f"Non-integer or non-finite {k}={v!r} for max_records={max_records}"
                        )
                    if v < 1 or v > max_records:
                        raise ExecutionBoundaryError(
                            f"Requested {k}={v} violates max_records={max_records}"
                        )
                elif k in _SOFT_LIMIT_KEYS:
                    if v is not None:
                        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                            raise ExecutionBoundaryError(
                                f"Invalid soft limit {k}={v!r}"
                            )
                elif isinstance(v, (dict, list, tuple)):
                    _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (dict, list, tuple)):
                    _walk(item)

    _walk(args)


class ConstraintEnforcer:
    """Enforces PolicyConstraint bounds strictly BEFORE tool handler execution."""

    def enforce_pre_execution(self, authorized: AuthorizedAction) -> None:
        """Validate AuthorizedAction expiry and PolicyConstraint bounds; raise ExecutionBoundaryError on violation."""
        expires_at = getattr(authorized, "expires_at", None)
        if expires_at is not None and datetime.now(UTC) > expires_at:
            raise ExecutionBoundaryError("AuthorizedAction expired before execution")

        constraints = authorized.constraints
        if constraints is None:
            return

        # 1. read_only enforcement
        if constraints.read_only and authorized.approved_operation in (
            OperationType.WRITE,
            OperationType.DELETE,
            OperationType.SEND,
            OperationType.EXECUTE,
        ):
            raise ExecutionBoundaryError(
                f"Operation '{authorized.approved_operation.value}' blocked by pre-execution read_only=True constraint"
            )

        # 2. path_prefix enforcement (resource + path-like arguments, component-boundary aware)
        if constraints.path_prefix is not None:
            validate_path_prefix(authorized.approved_resource or "", constraints.path_prefix)
            for key in ("path", "file_path", "filepath", "target_path"):
                arg_val = authorized.approved_arguments.get(key)
                if isinstance(arg_val, str) and arg_val.strip():
                    validate_path_prefix(arg_val, constraints.path_prefix)

        # 3. max_records enforcement on explicit record-count bounds (recursive; soft 'limit' clamped by query tools)
        if constraints.max_records is not None:
            _validate_max_records_recursive(authorized.approved_arguments, constraints.max_records)

        # 4. allowed_fields enforcement on requested projection / payload keys
        if constraints.allowed_fields is not None:
            allowed = set(constraints.allowed_fields)
            for key in ("fields", "columns", "select"):
                req_fields = authorized.approved_arguments.get(key)
                if isinstance(req_fields, (list, tuple, set)):
                    disallowed = [f for f in req_fields if f not in allowed]
                    if disallowed:
                        raise ExecutionBoundaryError(
                            f"Requested fields {disallowed} violate allowed_fields={sorted(allowed)}"
                        )
            for key in ("data", "record", "payload"):
                payload = authorized.approved_arguments.get(key)
                if isinstance(payload, dict):
                    disallowed = sorted(set(payload.keys()) - allowed)
                    if disallowed:
                        raise ExecutionBoundaryError(
                            f"Payload fields {disallowed} violate allowed_fields={sorted(allowed)}"
                        )

        # 5. custom_bounds enforcement (typed constraint_mode; fail-closed on unknown/malformed modes)
        custom_bounds = constraints.custom_bounds or {}
        if custom_bounds and "constraint_mode" in custom_bounds:
            mode = custom_bounds["constraint_mode"]
            if not isinstance(mode, str) or mode not in SUPPORTED_CONSTRAINT_MODES:
                raise ExecutionBoundaryError(
                    f"Unsupported or invalid constraint_mode={mode!r} (fail-closed)"
                )
            if mode == "scoped_single_send":
                _validate_scoped_single_send(authorized, custom_bounds)
            elif mode == "bounded_execution":
                _validate_bounded_execution(authorized, custom_bounds)
