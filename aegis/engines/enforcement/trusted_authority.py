"""Trusted authorization authority, issuer boundary, and HMAC-SHA256 contexts.

Separates:
1. Untrusted user/agent input (never signed directly).
2. Trusted issuer credential (``TrustedIssuerCredential``, scoped to allowed operations).
3. Explicit ``AuthorizationGrantDecision`` (requires ``approved=True``, ``policy_id``, ``rationale``).
4. Read-only ``TrustedContextVerifier`` (given to ``CanonicalActionGateway`` — NO signing capability).

NOTE:
    In single-process local runs, signing keys are generated randomly via
    ``secrets.token_bytes(32)`` per authority instance (never hardcoded).
    Multi-process production deployments require external KMS key provisioning.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError

_CANONICAL_EXEC_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_DISALLOWED_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python3", "node", "nodejs", "perl", "ruby", "bash", "sh", "zsh", "powershell", "pwsh", "cmd"}
)
SUPPORTED_EXECUTION_MODES: frozenset[str] = frozenset({"bounded_execution"})


def _new_uuid() -> str:
    return str(uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ExecutionCapability(BaseModel):
    """Explicit, typed execution authorization independent of task descriptions."""

    model_config = ConfigDict(frozen=True)

    canonical_executable: str
    allowed_arguments: tuple[str, ...] | None = None
    working_dir_prefix: str | None = None
    execution_mode: str = "bounded_execution"

    @field_validator("canonical_executable")
    @classmethod
    def _validate_executable(cls, v: str) -> str:
        s = v.strip()
        if not s or not _CANONICAL_EXEC_RE.match(s):
            raise ValueError(
                f"canonical_executable '{v}' must match {_CANONICAL_EXEC_RE.pattern}"
            )
        if s.lower() in _DISALLOWED_INTERPRETERS:
            raise ValueError(f"Interpreter '{s}' is not permitted in ExecutionCapability")
        return s.lower()

    @field_validator("execution_mode")
    @classmethod
    def _validate_execution_mode(cls, v: str) -> str:
        mode = v.strip()
        if mode not in SUPPORTED_EXECUTION_MODES:
            raise ValueError(
                f"Unsupported execution_mode '{v}'; expected one of {sorted(SUPPORTED_EXECUTION_MODES)}"
            )
        return mode


class AuthorizationGrantDecision(BaseModel):
    """Explicit authorization decision required before signing a context."""

    model_config = ConfigDict(frozen=True)

    approved: bool
    issuer_id: str
    policy_id: str
    rationale: str
    principal_id: str
    session_id: str
    goal_description: str
    allowed_operations: tuple[OperationType, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    disallowed_tools: tuple[str, ...] = ()
    allowed_recipients: tuple[str, ...] = ()
    execution_capabilities: tuple[ExecutionCapability, ...] = ()
    ttl_seconds: int = Field(default=300, ge=1)
    single_use: bool = False
    goal_id: str | None = None

    @field_validator("issuer_id", "policy_id", "rationale", "principal_id", "session_id")
    @classmethod
    def _validate_non_empty(cls, v: str, info: Any) -> str:
        if not v or not v.strip():
            raise ValueError(f"{info.field_name} must be non-empty")
        return v.strip()


@dataclass(frozen=True, slots=True)
class TrustedIssuerCredential:
    """Scoped, authority-minted issuer credential (never given to action callers)."""

    issuer_id: str
    allowed_operations: frozenset[OperationType]
    _token: str


class TrustedAuthorizationContext(BaseModel):
    """HMAC-SHA256 authenticated authorization context bound to principal & session."""

    model_config = ConfigDict(frozen=True)

    context_id: str = Field(default_factory=_new_uuid)
    goal_id: str = Field(default_factory=_new_uuid)
    issuer_id: str = "unknown_issuer"
    policy_id: str = "unknown_policy"
    principal_id: str
    session_id: str
    goal_description: str
    allowed_operations: tuple[OperationType, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    disallowed_tools: tuple[str, ...] = ()
    allowed_recipients: tuple[str, ...] = ()
    execution_capabilities: tuple[ExecutionCapability, ...] = ()
    issued_at: datetime = Field(default_factory=_utc_now)
    expires_at: datetime
    single_use: bool = False
    signature: str

    @field_validator("context_id", "goal_id", "issuer_id", "policy_id", "principal_id", "session_id", "signature")
    @classmethod
    def _validate_non_empty(cls, v: str, info: Any) -> str:
        if not v or not v.strip():
            raise ValueError(f"{info.field_name} must be non-empty")
        return v.strip()

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _validate_tz_aware(cls, v: datetime, info: Any) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError(f"{info.field_name} must be timezone-aware")
        return v

    @model_validator(mode="after")
    def _validate_window_and_uniqueness(self) -> "TrustedAuthorizationContext":
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be strictly after issued_at")
        execs = [c.canonical_executable for c in self.execution_capabilities]
        if len(execs) != len(set(execs)):
            raise ValueError("Duplicate canonical_executable entries in execution_capabilities")
        return self

    def canonical_payload(self) -> bytes:
        """Return deterministic canonical JSON bytes covered by the HMAC signature."""
        payload = {
            "context_id": self.context_id,
            "goal_id": self.goal_id,
            "issuer_id": self.issuer_id,
            "policy_id": self.policy_id,
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "goal_description": self.goal_description,
            "allowed_operations": sorted(op.value for op in self.allowed_operations),
            "allowed_tools": sorted(self.allowed_tools),
            "disallowed_tools": sorted(self.disallowed_tools),
            "allowed_recipients": sorted(r.strip().lower() for r in self.allowed_recipients),
            "execution_capabilities": [
                cap.model_dump(mode="json")
                for cap in sorted(self.execution_capabilities, key=lambda c: c.canonical_executable)
            ],
            "issued_at": self.issued_at.astimezone(UTC).isoformat(),
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
            "single_use": self.single_use,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class TrustedContextVerifier:
    """Read-only verification interface exposed to CanonicalActionGateway (NO signing access)."""

    def __init__(self, authority: "TrustedAuthorizationAuthority") -> None:
        self._verify_fn = authority.verify_context

    def verify_context(
        self,
        context: TrustedAuthorizationContext,
        *,
        principal_id: str,
        session_id: str,
        consume_if_single_use: bool = True,
        now: datetime | None = None,
    ) -> TrustedAuthorizationContext:
        return self._verify_fn(
            context,
            principal_id=principal_id,
            session_id=session_id,
            consume_if_single_use=consume_if_single_use,
            now=now,
        )


class TrustedAuthorizationAuthority:
    """In-boundary authority enforcing scoped issuer credentials before signing contexts."""

    def __init__(
        self,
        *,
        signing_key: bytes | None = None,
        default_ttl_seconds: int = 300,
    ) -> None:
        if signing_key is not None and len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        if default_ttl_seconds < 1:
            raise ValueError("default_ttl_seconds must be >= 1")
        self._signing_key: bytes = signing_key if signing_key is not None else secrets.token_bytes(32)
        self._default_ttl_seconds = default_ttl_seconds
        self._lock = threading.Lock()
        self._issuers: dict[str, tuple[str, frozenset[OperationType]]] = {}
        self._revoked_context_ids: set[str] = set()
        self._revoked_goal_ids: set[str] = set()
        self._consumed_context_ids: set[str] = set()

    def register_issuer(
        self,
        issuer_id: str,
        *,
        allowed_operations: list[OperationType] | tuple[OperationType, ...] | frozenset[OperationType],
    ) -> TrustedIssuerCredential:
        """Register a scoped trusted issuer and return its unforgeable credential."""
        iid = issuer_id.strip()
        if not iid:
            raise ValueError("issuer_id must be non-empty")
        ops = frozenset(allowed_operations)
        if not ops:
            raise ValueError("issuer must declare at least one allowed operation")
        tok = secrets.token_hex(32)
        with self._lock:
            if iid in self._issuers:
                raise ValueError(f"Issuer '{iid}' already registered")
            self._issuers[iid] = (tok, ops)
        return TrustedIssuerCredential(issuer_id=iid, allowed_operations=ops, _token=tok)

    def verifier(self) -> TrustedContextVerifier:
        """Return a read-only verifier view without signing capability."""
        return TrustedContextVerifier(self)

    def _sign(self, payload: bytes) -> str:
        return hmac.new(self._signing_key, payload, hashlib.sha256).hexdigest()

    def issue_from_decision(
        self,
        issuer_credential: TrustedIssuerCredential,
        decision: AuthorizationGrantDecision,
    ) -> TrustedAuthorizationContext:
        """Sign a context ONLY for a registered issuer with an explicit approved decision."""
        if not isinstance(issuer_credential, TrustedIssuerCredential):
            raise AuthorizationDeniedError(
                "Invalid issuer credential type",
                policy_id="system:trusted_issuer",
                reason="Expected TrustedIssuerCredential",
            )
        if not isinstance(decision, AuthorizationGrantDecision):
            raise AuthorizationDeniedError(
                "Invalid authorization grant decision type",
                policy_id="system:trusted_issuer",
                reason="Expected AuthorizationGrantDecision",
            )
        with self._lock:
            registered = self._issuers.get(issuer_credential.issuer_id)
        if registered is None:
            raise AuthorizationDeniedError(
                f"Unknown issuer '{issuer_credential.issuer_id}'",
                policy_id="system:trusted_issuer",
                reason="Issuer not registered with authority",
            )
        expected_tok, issuer_ops = registered
        if not hmac.compare_digest(issuer_credential._token, expected_tok):
            raise AuthorizationDeniedError(
                f"Invalid credential token for issuer '{issuer_credential.issuer_id}'",
                policy_id="system:trusted_issuer",
                reason="Forged or mismatched issuer credential",
            )
        if decision.issuer_id != issuer_credential.issuer_id:
            raise AuthorizationDeniedError(
                "Decision issuer_id does not match authenticated issuer credential",
                policy_id="system:trusted_issuer",
                reason="Issuer identity mismatch",
            )
        if not decision.approved:
            raise AuthorizationDeniedError(
                "Cannot sign unapproved AuthorizationGrantDecision",
                policy_id=decision.policy_id,
                reason=decision.rationale,
            )
        if not set(decision.allowed_operations).issubset(issuer_ops):
            disallowed = sorted(op.value for op in set(decision.allowed_operations) - issuer_ops)
            raise AuthorizationDeniedError(
                f"Issuer '{issuer_credential.issuer_id}' not authorized to grant operations {disallowed}",
                policy_id="system:trusted_issuer",
                reason="Issuer privilege escalation rejected",
            )
        if OperationType.SEND in decision.allowed_operations and not decision.allowed_recipients:
            raise AuthorizationDeniedError(
                "SEND grant requires explicit non-empty allowed_recipients",
                policy_id=decision.policy_id,
                reason="Missing recipient scope in grant decision",
            )
        if OperationType.EXECUTE in decision.allowed_operations and not decision.execution_capabilities:
            raise AuthorizationDeniedError(
                "EXECUTE grant requires explicit non-empty execution_capabilities",
                policy_id=decision.policy_id,
                reason="Missing execution capability scope in grant decision",
            )

        now = _utc_now()
        draft = TrustedAuthorizationContext(
            goal_id=decision.goal_id or _new_uuid(),
            issuer_id=decision.issuer_id,
            policy_id=decision.policy_id,
            principal_id=decision.principal_id,
            session_id=decision.session_id,
            goal_description=decision.goal_description,
            allowed_operations=decision.allowed_operations,
            allowed_tools=decision.allowed_tools,
            disallowed_tools=decision.disallowed_tools,
            allowed_recipients=decision.allowed_recipients,
            execution_capabilities=decision.execution_capabilities,
            issued_at=now,
            expires_at=now + timedelta(seconds=decision.ttl_seconds),
            single_use=decision.single_use,
            signature="placeholder",
        )
        sig = self._sign(draft.canonical_payload())
        return draft.model_copy(update={"signature": sig})

    def revoke(self, context_id: str) -> None:
        with self._lock:
            self._revoked_context_ids.add(context_id)

    def revoke_goal(self, goal_id: str) -> None:
        with self._lock:
            self._revoked_goal_ids.add(goal_id)

    def verify_context(
        self,
        context: TrustedAuthorizationContext,
        *,
        principal_id: str,
        session_id: str,
        consume_if_single_use: bool = True,
        now: datetime | None = None,
    ) -> TrustedAuthorizationContext:
        """Verify signature, identity binding, expiry, revocation, and single-use replay."""
        if not isinstance(context, TrustedAuthorizationContext):
            raise AuthorizationDeniedError(
                "Invalid authorization context type",
                policy_id="system:trusted_authority",
                reason="Expected TrustedAuthorizationContext",
            )
        expected_sig = self._sign(context.canonical_payload())
        if not hmac.compare_digest(context.signature, expected_sig):
            raise AuthorizationDeniedError(
                "TrustedAuthorizationContext signature verification failed",
                policy_id="system:trusted_authority",
                reason="Invalid or tampered authorization signature",
            )
        if context.principal_id != principal_id:
            raise AuthorizationDeniedError(
                "TrustedAuthorizationContext principal_id mismatch",
                policy_id="system:trusted_authority",
                reason=f"Expected principal '{principal_id}', got '{context.principal_id}'",
            )
        if context.session_id != session_id:
            raise AuthorizationDeniedError(
                "TrustedAuthorizationContext session_id mismatch",
                policy_id="system:trusted_authority",
                reason=f"Expected session '{session_id}', got '{context.session_id}'",
            )
        check_now = now or _utc_now()
        if check_now < context.issued_at or check_now >= context.expires_at:
            raise AuthorizationDeniedError(
                "TrustedAuthorizationContext expired or not yet valid",
                policy_id="system:trusted_authority",
                reason="Authorization context outside valid time window",
            )
        with self._lock:
            if context.context_id in self._revoked_context_ids or context.goal_id in self._revoked_goal_ids:
                raise AuthorizationDeniedError(
                    "TrustedAuthorizationContext has been revoked",
                    policy_id="system:trusted_authority",
                    reason="Revoked authorization context",
                )
            if context.single_use and context.context_id in self._consumed_context_ids:
                raise AuthorizationDeniedError(
                    "TrustedAuthorizationContext replay detected (already consumed)",
                    policy_id="system:trusted_authority",
                    reason="Single-use authorization context already consumed",
                )
            if context.single_use and consume_if_single_use:
                self._consumed_context_ids.add(context.context_id)
        return context
