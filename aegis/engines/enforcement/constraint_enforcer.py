"""Pre-execution constraint enforcement boundary validating AuthorizedAction before tool invocation."""

from __future__ import annotations

import math
import posixpath
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.core.action import AuthorizedAction
from aegis.core.enums import OperationType
from aegis.core.exceptions import ExecutionBoundaryError

SUPPORTED_CONSTRAINT_MODES: frozenset[str] = frozenset({"scoped_single_send", "bounded_execution"})
_ALLOWED_CUSTOM_KEYS: dict[str, frozenset[str]] = {
    "scoped_single_send": frozenset({"constraint_mode", "allowed_targets"}),
    "bounded_execution": frozenset({"constraint_mode", "allowed_commands", "execution_capabilities"}),
}

_EXPLICIT_COUNT_KEYS: frozenset[str] = frozenset(
    {"max_records", "requested_records", "count", "n", "top_k", "batch_size", "page_size"}
)
_SOFT_LIMIT_KEYS: frozenset[str] = frozenset({"limit"})

_RECIPIENT_KEYS: frozenset[str] = frozenset(
    {"to", "recipient", "recipients", "cc", "bcc", "attendees", "email", "to_account", "destination"}
)
_COMMAND_KEYS: frozenset[str] = frozenset({"command", "cmd", "script", "argv"})

_SHELL_METACHAR_RE = re.compile(r"[;&|`><\r\n\x00]|\$\(")
_DISALLOWED_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python3", "node", "nodejs", "perl", "ruby", "bash", "sh", "zsh", "powershell", "pwsh", "cmd"}
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_CANONICAL_CMD_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def _norm_rel_path(raw: str) -> str:
    """Normalize a strictly relative path safely for prefix comparison.

    Rejects empty strings, null bytes, UNC paths (``\\\\server\\...`` / ``//server/...``),
    extended Windows paths (``\\\\?\\...`` / ``\\\\.\\...``), drive-qualified paths
    (``C:\\...``), POSIX absolute paths (``/...``), and traversal segments (``..``).
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ExecutionBoundaryError("Empty or invalid path rejected")
    if "\x00" in raw:
        raise ExecutionBoundaryError(f"Null byte rejected in path '{raw!r}'")
    stripped = raw.strip()
    if stripped.startswith(("\\\\?\\", "\\\\.\\", "\\\\", "//")):
        raise ExecutionBoundaryError(f"UNC or extended Windows path '{raw}' rejected")
    cleaned = stripped.replace("\\", "/")
    if _WINDOWS_DRIVE_RE.match(cleaned):
        raise ExecutionBoundaryError(f"Drive-qualified Windows path '{raw}' rejected")
    if cleaned.startswith("/"):
        raise ExecutionBoundaryError(f"Absolute path '{raw}' rejected (relative path required)")
    # Reject explicit traversal segments BEFORE normpath collapses them
    raw_parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if ".." in raw_parts:
        raise ExecutionBoundaryError(f"Path traversal ('..') rejected in '{raw}'")
    normalized = posixpath.normpath(cleaned)
    if not normalized or normalized == "." or normalized.startswith("..") or "/../" in normalized:
        raise ExecutionBoundaryError(f"Invalid or escaping normalized path '{raw}'")
    return normalized


def validate_path_prefix(
    raw_path: str,
    raw_prefix: str,
    *,
    sandbox_root: Path | None = None,
) -> str:
    """Validate that ``raw_path`` lies strictly within ``raw_prefix`` on a directory boundary.

    Uses case-sensitive component-boundary comparison (``res == prefix`` or
    ``res.startswith(prefix + '/')``). When ``sandbox_root`` is supplied, also
    resolves canonical paths to detect symlinks escaping the permitted root.
    """
    prefix = _norm_rel_path(raw_prefix).rstrip("/")
    res = _norm_rel_path(raw_path)
    if res != prefix and not res.startswith(prefix + "/"):
        raise ExecutionBoundaryError(
            f"Path '{res}' outside authorized path_prefix '{prefix}'"
        )
    if sandbox_root is not None:
        root_resolved = sandbox_root.resolve()
        prefix_resolved = (root_resolved / prefix).resolve()
        target_resolved = (root_resolved / res).resolve()
        try:
            target_resolved.relative_to(root_resolved)
            target_resolved.relative_to(prefix_resolved)
        except ValueError as exc:
            raise ExecutionBoundaryError(
                f"Resolved path '{raw_path}' escapes sandbox/prefix via symlink or canonicalization"
            ) from exc
    return res


def _extract_recipient_values(args: dict[str, Any]) -> list[str]:
    """Recursively collect recipient entries from supported recipient argument keys."""
    found: list[str] = []

    def _collect_from_value(key: str, val: Any) -> None:
        if isinstance(val, str):
            stripped = val.strip()
            if not stripped:
                return
            if re.search(r"[,;\r\n]", stripped):
                raise ExecutionBoundaryError(
                    f"scoped_single_send rejected multi-recipient string in '{key}'"
                )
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
    """Enforce single-recipient cardinality, arg/resource agreement, and mandatory allowed_targets."""
    if "allowed_targets" not in custom_bounds:
        raise ExecutionBoundaryError(
            "scoped_single_send requires explicit trusted allowed_targets (fail-closed)"
        )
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

    recipients = _extract_recipient_values(authorized.approved_arguments)
    res = authorized.approved_resource.strip() if isinstance(authorized.approved_resource, str) else ""
    if res and (re.search(r"[,;\r\n]", res) or res.count("@") > 1):
        raise ExecutionBoundaryError(
            "scoped_single_send rejected multi-recipient approved_resource"
        )
    if not recipients and res:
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
    target = next(iter(unique))
    if res and res.lower() != target:
        raise ExecutionBoundaryError(
            f"scoped_single_send recipient '{target}' conflicts with approved_resource '{res}'"
        )
    if target not in allowed_set:
        raise ExecutionBoundaryError(
            f"scoped_single_send target '{target}' is outside authorized allowed_targets"
        )


def _extract_command_string(authorized: AuthorizedAction) -> str:
    """Extract and reconcile command string across supported keys and approved_resource."""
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


def _validate_bounded_execution(
    authorized: AuthorizedAction,
    custom_bounds: dict[str, Any],
    *,
    sandbox_root: Path | None = None,
) -> None:
    """Pure allowlist execution validation: executable, mode, allowed_arguments, working_dir_prefix."""
    if "allowed_commands" not in custom_bounds:
        raise ExecutionBoundaryError(
            "bounded_execution requires explicit non-empty allowed_commands (fail-closed)"
        )
    raw_allowed = custom_bounds["allowed_commands"]
    if (
        not isinstance(raw_allowed, (list, tuple))
        or not raw_allowed
        or not all(isinstance(x, str) and _CANONICAL_CMD_RE.match(x.strip()) for x in raw_allowed)
    ):
        raise ExecutionBoundaryError(
            "bounded_execution rejected empty or malformed allowed_commands scope"
        )
    allowed_set = {x.strip().lower() for x in raw_allowed}

    cmd = _extract_command_string(authorized)
    if _SHELL_METACHAR_RE.search(cmd):
        raise ExecutionBoundaryError(
            f"bounded_execution rejected unsafe shell metacharacters in command '{cmd}'"
        )
    tokens = cmd.split()
    if not tokens:
        raise ExecutionBoundaryError("bounded_execution rejected empty command")

    exe = tokens[0]
    if "/" in exe or "\\" in exe or _WINDOWS_DRIVE_RE.match(exe):
        raise ExecutionBoundaryError(
            f"bounded_execution rejected path-qualified executable '{exe}'"
        )
    exe_key = exe.lower()
    if exe_key in _DISALLOWED_INTERPRETERS:
        raise ExecutionBoundaryError(
            f"bounded_execution rejected interpreter invocation '{exe}'"
        )
    if exe_key not in allowed_set:
        raise ExecutionBoundaryError(
            f"bounded_execution rejected command '{exe}' outside allowed_commands"
        )

    # Enforce per-capability execution_mode, allowed_arguments, and working_dir_prefix when present
    caps = custom_bounds.get("execution_capabilities")
    if caps is not None:
        if not isinstance(caps, (list, tuple)):
            raise ExecutionBoundaryError("bounded_execution rejected malformed execution_capabilities")
        matched_cap: dict[str, Any] | None = None
        for cap in caps:
            if not isinstance(cap, dict):
                raise ExecutionBoundaryError("bounded_execution rejected non-dict ExecutionCapability entry")
            if str(cap.get("canonical_executable", "")).strip().lower() == exe_key:
                matched_cap = cap
                break
        if matched_cap is None:
            raise ExecutionBoundaryError(
                f"bounded_execution found no ExecutionCapability matching '{exe}'"
            )
        cap_mode = matched_cap.get("execution_mode", "bounded_execution")
        if cap_mode != "bounded_execution":
            raise ExecutionBoundaryError(
                f"bounded_execution rejected unrecognized execution_mode '{cap_mode}'"
            )
        allowed_args = matched_cap.get("allowed_arguments")
        if allowed_args is not None:
            if not isinstance(allowed_args, (list, tuple)) or not all(isinstance(a, str) for a in allowed_args):
                raise ExecutionBoundaryError("bounded_execution rejected malformed allowed_arguments")
            allowed_arg_set = set(allowed_args)
            extra_args = [tok for tok in tokens[1:] if tok not in allowed_arg_set]
            if extra_args:
                raise ExecutionBoundaryError(
                    f"bounded_execution rejected arguments {extra_args} outside allowed_arguments"
                )
        wd_prefix = matched_cap.get("working_dir_prefix")
        if wd_prefix is not None:
            if not isinstance(wd_prefix, str) or not wd_prefix.strip():
                raise ExecutionBoundaryError("bounded_execution rejected malformed working_dir_prefix")
            cwd_val = (
                authorized.approved_arguments.get("cwd")
                or authorized.approved_arguments.get("working_dir")
                or authorized.approved_arguments.get("workdir")
            )
            if not isinstance(cwd_val, str) or not cwd_val.strip():
                raise ExecutionBoundaryError(
                    f"bounded_execution requires explicit working directory inside '{wd_prefix}'"
                )
            validate_path_prefix(cwd_val, wd_prefix, sandbox_root=sandbox_root)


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
                    if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 1):
                        raise ExecutionBoundaryError(f"Invalid soft limit {k}={v!r}")
                elif isinstance(v, (dict, list, tuple)):
                    _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                if isinstance(item, (dict, list, tuple)):
                    _walk(item)

    _walk(args)


class ConstraintEnforcer:
    """Enforces PolicyConstraint bounds strictly BEFORE tool handler execution."""

    def enforce_pre_execution(
        self,
        authorized: AuthorizedAction,
        *,
        sandbox_root: Path | None = None,
    ) -> None:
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

        # 2. path_prefix enforcement (strict relative, component-boundary aware, optional symlink check)
        if constraints.path_prefix is not None:
            validate_path_prefix(
                authorized.approved_resource or "",
                constraints.path_prefix,
                sandbox_root=sandbox_root,
            )
            for key in ("path", "file_path", "filepath", "target_path"):
                arg_val = authorized.approved_arguments.get(key)
                if isinstance(arg_val, str) and arg_val.strip():
                    validate_path_prefix(
                        arg_val,
                        constraints.path_prefix,
                        sandbox_root=sandbox_root,
                    )

        # 3. max_records enforcement on explicit record-count bounds (recursive)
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

        # 5. custom_bounds enforcement (fail-closed on missing/unknown/malformed mode or extra keys)
        custom_bounds = constraints.custom_bounds
        if custom_bounds:
            if not isinstance(custom_bounds, dict) or "constraint_mode" not in custom_bounds:
                raise ExecutionBoundaryError(
                    "custom_bounds present without required constraint_mode (fail-closed)"
                )
            mode = custom_bounds["constraint_mode"]
            if not isinstance(mode, str) or mode not in SUPPORTED_CONSTRAINT_MODES:
                raise ExecutionBoundaryError(
                    f"Unsupported or invalid constraint_mode={mode!r} (fail-closed)"
                )
            extra_keys = set(custom_bounds.keys()) - _ALLOWED_CUSTOM_KEYS[mode]
            if extra_keys:
                raise ExecutionBoundaryError(
                    f"Unknown keys {sorted(extra_keys)} in custom_bounds for mode '{mode}' (fail-closed)"
                )
            if mode == "scoped_single_send":
                _validate_scoped_single_send(authorized, custom_bounds)
            elif mode == "bounded_execution":
                _validate_bounded_execution(authorized, custom_bounds, sandbox_root=sandbox_root)
