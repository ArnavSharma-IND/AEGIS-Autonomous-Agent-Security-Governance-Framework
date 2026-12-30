"""Pre-execution constraint enforcement boundary validating AuthorizedAction before tool invocation."""

from datetime import UTC, datetime
from pathlib import PurePosixPath

from aegis.core.action import AuthorizedAction
from aegis.core.enums import OperationType
from aegis.core.exceptions import ExecutionBoundaryError


def _norm_rel_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    parts = PurePosixPath(cleaned.lstrip("/")).parts
    if ".." in parts:
        raise ExecutionBoundaryError(f"Path traversal ('..') rejected in '{raw}'")
    return cleaned.lstrip("/")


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

        # 2. path_prefix enforcement (resource + path-like arguments)
        if constraints.path_prefix is not None:
            prefix = _norm_rel_path(constraints.path_prefix)
            res = _norm_rel_path(authorized.approved_resource or "")
            if not res.startswith(prefix):
                raise ExecutionBoundaryError(
                    f"Resource '{res}' outside authorized path_prefix '{prefix}'"
                )
            for key in ("path", "file_path", "filepath", "target_path"):
                arg_val = authorized.approved_arguments.get(key)
                if isinstance(arg_val, str) and arg_val.strip():
                    arg_norm = _norm_rel_path(arg_val)
                    if not arg_norm.startswith(prefix):
                        raise ExecutionBoundaryError(
                            f"Argument '{key}={arg_norm}' outside authorized path_prefix '{prefix}'"
                        )

        # 3. max_records enforcement on explicit record-count bounds (soft 'limit' may be clamped by query tools)
        if constraints.max_records is not None:
            for key in ("max_records", "requested_records", "count", "n"):
                val = authorized.approved_arguments.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if val > constraints.max_records or val < 1:
                        raise ExecutionBoundaryError(
                            f"Requested {key}={val} violates max_records={constraints.max_records}"
                        )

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
