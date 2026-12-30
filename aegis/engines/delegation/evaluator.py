"""Delegation evaluation, permission attenuation, and revocation enforcement."""

import fnmatch
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.action import ActionEnvelope
from aegis.core.identity import DelegationHop, DelegationStatus


class DelegationEvaluationResult(BaseModel):
    """Structured outcome of delegation-chain verification."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    reason: str
    effective_permissions: list[str] = Field(default_factory=list)
    depth: int = 0
    flags: list[str] = Field(default_factory=list)


class DelegationRegistry:
    """Tracks revoked delegation IDs for immediate revocation propagation."""

    def __init__(self) -> None:
        self._revoked_ids: set[str] = set()

    def revoke(self, delegation_id: str) -> None:
        self._revoked_ids.add(delegation_id)

    def is_revoked(self, delegation_id: str) -> bool:
        return delegation_id in self._revoked_ids


def _scope_matches_resource(resource: str | None, scopes: list[str]) -> bool:
    if not scopes:
        return True
    if resource is None:
        return False
    cleaned = resource.replace("\\", "/").lstrip("/")
    return any(fnmatch.fnmatch(cleaned, pat.replace("\\", "/").lstrip("/")) for pat in scopes)


class DelegationEvaluator:
    """Enforces intersection-based permission attenuation and delegation invariants."""

    def __init__(
        self,
        *,
        max_depth: int = 3,
        registry: DelegationRegistry | None = None,
    ) -> None:
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1")
        self._max_depth = max_depth
        self._registry = registry or DelegationRegistry()

    @property
    def registry(self) -> DelegationRegistry:
        return self._registry

    def evaluate(
        self,
        envelope: ActionEnvelope,
        *,
        parent_permissions: set[str] | None = None,
    ) -> DelegationEvaluationResult:
        """Verify delegation chain integrity, attenuation, depth, expiry, and revocation."""
        chain: list[DelegationHop] = envelope.delegation_chain
        if not chain:
            return DelegationEvaluationResult(
                allowed=True,
                reason="No delegation chain present (direct invocation)",
                depth=0,
            )

        if len(chain) > self._max_depth:
            return DelegationEvaluationResult(
                allowed=False,
                reason=f"Delegation depth {len(chain)} exceeds maximum allowed depth {self._max_depth}",
                depth=len(chain),
                flags=["excessive_delegation_depth"],
            )

        now = datetime.now(UTC)
        effective: set[str] | None = set(parent_permissions) if parent_permissions is not None else None
        prev_expiry: datetime | None = None

        for idx, hop in enumerate(chain):
            # 1. Revocation check (propagates if any ancestor in chain is revoked)
            if hop.status == DelegationStatus.REVOKED or self._registry.is_revoked(hop.delegation_id):
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Delegation '{hop.delegation_id}' at hop {idx} is revoked",
                    depth=len(chain),
                    flags=["revoked_delegation"],
                )

            # 2. Expiry check & inheritance
            if hop.status == DelegationStatus.EXPIRED or (
                hop.expires_at is not None and now > hop.expires_at
            ):
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Delegation '{hop.delegation_id}' at hop {idx} has expired",
                    depth=len(chain),
                    flags=["expired_delegation"],
                )
            if prev_expiry is not None:
                if hop.expires_at is None or hop.expires_at > prev_expiry:
                    return DelegationEvaluationResult(
                        allowed=False,
                        reason=f"Child delegation at hop {idx} exceeds parent expiry",
                        depth=len(chain),
                        flags=["expiry_escalation"],
                    )
            if hop.expires_at is not None:
                prev_expiry = hop.expires_at

            # 3. Session binding (prevent cross-session replay)
            if hop.session_id is not None and hop.session_id != envelope.session_id:
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Cross-session delegation replay detected at hop {idx}",
                    depth=len(chain),
                    flags=["cross_session_delegation"],
                )

            # 4. Principal consistency
            if hop.child_principal_id is not None and hop.child_principal_id != envelope.principal_id:
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Delegation principal mismatch at hop {idx}",
                    depth=len(chain),
                    flags=["principal_mismatch"],
                )

            # 5. Re-delegation authorization
            if idx < len(chain) - 1 and not hop.allow_redelegation:
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Unauthorized re-delegation after hop {idx} (allow_redelegation=False)",
                    depth=len(chain),
                    flags=["unauthorized_redelegation"],
                )

            # 6. Attenuation flag & permission intersection:
            # Child Permissions = Parent Effective Permissions ∩ Delegated Permissions
            if not hop.attenuated:
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Unattenuated delegation at hop {idx} is forbidden",
                    depth=len(chain),
                    flags=["unattenuated_delegation"],
                )

            hop_perms = set(hop.granted_scope)
            if effective is None:
                effective = hop_perms
            else:
                if not hop_perms.issubset(effective):
                    escalated = sorted(hop_perms - effective)
                    return DelegationEvaluationResult(
                        allowed=False,
                        reason=f"Privilege escalation at hop {idx}: {escalated} not in parent scope",
                        depth=len(chain),
                        flags=["privilege_escalation"],
                    )
                effective = effective.intersection(hop_perms)

            # 7. Resource-scope intersection check
            if hop.resource_scope and not _scope_matches_resource(envelope.resource, hop.resource_scope):
                return DelegationEvaluationResult(
                    allowed=False,
                    reason=f"Resource '{envelope.resource}' outside delegated resource_scope at hop {idx}",
                    depth=len(chain),
                    flags=["delegated_resource_violation"],
                )

        # 8. Requested tool must be in final attenuated effective permissions (if scopes specified)
        if effective is not None and envelope.tool_name not in effective:
            return DelegationEvaluationResult(
                allowed=False,
                reason=f"Tool '{envelope.tool_name}' not permitted by attenuated delegation scope",
                effective_permissions=sorted(effective),
                depth=len(chain),
                flags=["delegated_tool_denied"],
            )

        return DelegationEvaluationResult(
            allowed=True,
            reason="Delegation chain verified with monotonic attenuation",
            effective_permissions=sorted(effective) if effective is not None else [],
            depth=len(chain),
        )
