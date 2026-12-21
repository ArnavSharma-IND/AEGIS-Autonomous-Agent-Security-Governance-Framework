"""Human approval manager with atomic consumption, expiry, and action-hash binding."""

import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import uuid4

from aegis.core.action import ActionEnvelope
from aegis.core.exceptions import ApprovalIntegrityError


class ApprovalLifecycleStatus(StrEnum):
    APPROVAL_PENDING = "APPROVAL_PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


@dataclass(frozen=True, slots=True)
class ApprovalGrant:
    """Single-use, time-bounded human approval bound to a specific ActionEnvelope."""

    approval_id: str
    action_id: str
    action_hash: str
    session_id: str
    agent_id: str
    principal_id: str
    approver_id: str
    granted_at: datetime
    expires_at: datetime
    notes: str | None = None


class HumanApprovalManager:
    """Thread-safe manager for single-use, expiring human approvals."""

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive")
        self._default_ttl = timedelta(seconds=default_ttl_seconds)
        self._grants: dict[str, ApprovalGrant] = {}
        self._consumed: set[str] = set()
        self._rejected: dict[str, str] = {}
        self._lock = threading.Lock()

    def reject(self, approval_id: str, *, approver_id: str, reason: str = "Rejected by reviewer") -> None:
        """Explicitly reject an approval request so it can never be consumed."""
        with self._lock:
            if approval_id not in self._grants:
                raise ApprovalIntegrityError(f"Unknown approval_id '{approval_id}'")
            if approval_id in self._consumed:
                raise ApprovalIntegrityError(f"Approval '{approval_id}' already consumed")
            self._rejected[approval_id] = f"{approver_id}: {reason}"

    def get_status(self, approval_id: str) -> ApprovalLifecycleStatus:
        with self._lock:
            grant = self._grants.get(approval_id)
            if grant is None:
                return ApprovalLifecycleStatus.APPROVAL_PENDING
            if approval_id in self._rejected:
                return ApprovalLifecycleStatus.REJECTED
            if approval_id in self._consumed:
                return ApprovalLifecycleStatus.CONSUMED
            if datetime.now(UTC) > grant.expires_at:
                return ApprovalLifecycleStatus.EXPIRED
            return ApprovalLifecycleStatus.APPROVED

    def approve(
        self,
        envelope: ActionEnvelope,
        *,
        approver_id: str,
        ttl_seconds: int | None = None,
        notes: str | None = None,
    ) -> ApprovalGrant:
        """Issue a single-use, expiring approval bound to the exact canonical hash."""
        if not approver_id.strip():
            raise ApprovalIntegrityError("approver_id must be non-empty")
        ttl = self._default_ttl if ttl_seconds is None else timedelta(seconds=ttl_seconds)
        if ttl.total_seconds() <= 0:
            raise ApprovalIntegrityError("Approval TTL must be positive")

        now = datetime.now(UTC)
        approval_id = str(uuid4())
        grant = ApprovalGrant(
            approval_id=approval_id,
            action_id=envelope.action_id,
            action_hash=envelope.canonical_hash(),
            session_id=envelope.session_id,
            agent_id=envelope.agent_id,
            principal_id=envelope.principal_id,
            approver_id=approver_id.strip(),
            granted_at=now,
            expires_at=now + ttl,
            notes=notes,
        )
        with self._lock:
            self._grants[approval_id] = grant
        return grant

    def verify_and_consume(self, approval_id: str, envelope: ActionEnvelope) -> ApprovalGrant:
        """Atomically verify approval existence, expiry, identity/hash binding, and consume."""
        now = datetime.now(UTC)
        current_hash = envelope.canonical_hash()

        with self._lock:
            grant = self._grants.get(approval_id)
            if grant is None:
                raise ApprovalIntegrityError(f"Unknown approval_id '{approval_id}'")
            if approval_id in self._rejected:
                raise ApprovalIntegrityError(f"Approval '{approval_id}' was rejected ({self._rejected[approval_id]})")
            if approval_id in self._consumed:
                raise ApprovalIntegrityError(f"Approval '{approval_id}' has already been consumed")
            if now > grant.expires_at:
                raise ApprovalIntegrityError(f"Approval '{approval_id}' has expired")
            if grant.session_id != envelope.session_id:
                raise ApprovalIntegrityError(
                    "Approval invalidated: session_id does not match approved session"
                )
            if grant.agent_id != envelope.agent_id:
                raise ApprovalIntegrityError(
                    "Approval invalidated: agent_id does not match approved agent"
                )
            if grant.principal_id != envelope.principal_id:
                raise ApprovalIntegrityError(
                    "Approval invalidated: principal_id does not match approved principal"
                )
            if grant.action_hash != current_hash:
                raise ApprovalIntegrityError(
                    "Approval invalidated: action parameters or context changed after approval"
                )
            if grant.action_id != envelope.action_id:
                raise ApprovalIntegrityError(
                    "Approval invalidated: action_id does not match approved action"
                )

            self._consumed.add(approval_id)
            return grant
