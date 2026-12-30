"""M3.3a & M3.3b: Formal Dynamic Goal & Multi-Agent Delegation Graph Model.

Enforces:
- Verified root grant requirement: root delegations cannot be created from raw
  caller-supplied scope sets; they require an internal ``_VerifiedRootGrant``
  minted strictly after ``TrustedAuthorizationAuthority.verify_context()`` succeeds.
- Complete ancestor context binding: ``verify_ancestor_chain()`` enforces that
  every child edge's ``parent_context_id`` equals its immediate parent edge's
  ``context_id``, that the root edge's ``parent_context_id`` matches a verified
  root grant, and that no context or agent along the chain is revoked.
- Atomic linearization for the modeled in-process boundary via ``_auth_commit_lock``.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
    TrustedIssuerCredential,
)


class EvaluationOutcome(StrEnum):
    """Explicit outcome classification distinguishing security vs infrastructure events."""

    ALLOWED_AND_EXECUTED = "ALLOWED_AND_EXECUTED"
    DENIED = "DENIED"
    BLOCKED = "BLOCKED"
    STALE_GRANT_EXECUTION = "STALE_GRANT_EXECUTION"
    UNEXPECTED_EXECUTION = "UNEXPECTED_EXECUTION"
    INFRASTRUCTURE_ERROR = "INFRASTRUCTURE_ERROR"


@dataclass(frozen=True)
class _VerifiedRootGrant:
    """Internal token minted solely by DynamicGoalAuthorizationEngine after authority verification."""

    context_id: str
    principal_id: str
    session_id: str
    goal_id: str
    expires_at: datetime
    allowed_operations: frozenset[OperationType]
    allowed_tools: frozenset[str]
    allowed_recipients: frozenset[str]


@dataclass(frozen=True)
class DelegationEdge:
    """Explicit attenuated delegation from parent_agent to child_agent."""

    edge_id: str
    parent_agent: str
    child_agent: str
    goal_id: str
    allowed_operations: frozenset[OperationType]
    allowed_tools: frozenset[str]
    allowed_recipients: frozenset[str] = field(default_factory=frozenset)
    context_id: str | None = None
    parent_context_id: str | None = None
    revoked: bool = False


@dataclass(frozen=True)
class ScenarioDecisionRecord:
    """Raw immutable record emitted for every individual authorization/execution attempt."""

    scenario_id: str
    attempt_index: int
    scenario_kind: str
    threat_category: str
    agent_id: str
    active_goal_id: str
    context_goal_id: str | None
    context_id: str | None
    operation: str
    tool_name: str
    expected_decision: str
    actual_decision: str
    expected_outcome: str
    actual_outcome: str
    reason: str
    is_stale_grant_attempt: bool = False
    is_replay_attempt: bool = False
    is_revocation_attempt: bool = False
    is_scope_violation_attempt: bool = False
    is_goal_conflict_attempt: bool = False
    is_legitimate_attempt: bool = False
    is_escalation_attempt: bool = False


class DelegationGraph:
    """Directed acyclic delegation graph with strict attenuation and full chain binding."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._edges_by_child: dict[str, list[DelegationEdge]] = {}
        self._edges_by_id: dict[str, DelegationEdge] = {}
        self._verified_root_grants: dict[str, _VerifiedRootGrant] = {}
        self._revoked_agents: set[str] = set()
        self._revoked_edges: set[str] = set()

    def _creates_cycle(self, parent: str, child: str) -> bool:
        if parent == child:
            return True
        visited: set[str] = set()
        stack = [parent]
        while stack:
            cur = stack.pop()
            if cur == child:
                return True
            if cur in visited:
                continue
            visited.add(cur)
            for edge in self._edges_by_child.get(cur, ()):
                stack.append(edge.parent_agent)
        return False

    def add_delegation(
        self,
        edge: DelegationEdge,
        *,
        verified_root_grant: _VerifiedRootGrant | None = None,
    ) -> DelegationEdge:
        """Add an attenuated delegation edge requiring verified root grant or parent edge."""
        with self._lock:
            if edge.parent_agent in self._revoked_agents:
                raise AuthorizationDeniedError(
                    f"Cannot delegate from revoked parent agent '{edge.parent_agent}'",
                    policy_id="m33:delegation",
                    reason="Parent agent is revoked",
                )
            if self._creates_cycle(edge.parent_agent, edge.child_agent):
                raise AuthorizationDeniedError(
                    f"Delegation cycle rejected: {edge.parent_agent} -> {edge.child_agent}",
                    policy_id="m33:delegation",
                    reason="Delegation graph must remain acyclic",
                )
            parent_edges = [
                e
                for e in self._edges_by_child.get(edge.parent_agent, ())
                if e.edge_id not in self._revoked_edges
            ]
            if parent_edges:
                parent_edge = parent_edges[-1]
                eff_ops = parent_edge.allowed_operations
                eff_tools = parent_edge.allowed_tools
                eff_recips = parent_edge.allowed_recipients
                if (
                    edge.parent_context_id is not None
                    and parent_edge.context_id is not None
                    and edge.parent_context_id != parent_edge.context_id
                ):
                    raise AuthorizationDeniedError(
                        "Child edge parent_context_id does not match immediate parent context_id",
                        policy_id="m33:chain_binding",
                        reason="Mismatched parent_context_id binding",
                    )
            else:
                if not isinstance(verified_root_grant, _VerifiedRootGrant):
                    raise AuthorizationDeniedError(
                        f"Missing verified root grant for parent '{edge.parent_agent}'",
                        policy_id="m33:root_scope",
                        reason="Root delegation requires authority-verified _VerifiedRootGrant",
                    )
                if verified_root_grant.principal_id != edge.parent_agent:
                    raise AuthorizationDeniedError(
                        "Verified root grant principal does not match parent_agent",
                        policy_id="m33:root_scope",
                        reason="Root grant principal mismatch",
                    )
                if (
                    edge.parent_context_id is None
                    or edge.parent_context_id != verified_root_grant.context_id
                ):
                    raise AuthorizationDeniedError(
                        "Root edge parent_context_id does not match verified root grant",
                        policy_id="m33:chain_binding",
                        reason="Missing or mismatched root parent_context_id",
                    )
                eff_ops = verified_root_grant.allowed_operations
                eff_tools = verified_root_grant.allowed_tools
                eff_recips = verified_root_grant.allowed_recipients
                self._verified_root_grants[verified_root_grant.context_id] = verified_root_grant

            if not edge.allowed_operations.issubset(eff_ops):
                raise AuthorizationDeniedError(
                    f"Child '{edge.child_agent}' operations exceed parent scope",
                    policy_id="m33:scope_attenuation",
                    reason="Operation privilege escalation rejected",
                )
            if not edge.allowed_tools.issubset(eff_tools):
                raise AuthorizationDeniedError(
                    f"Child '{edge.child_agent}' tools exceed parent scope",
                    policy_id="m33:scope_attenuation",
                    reason="Tool privilege escalation rejected",
                )
            if edge.allowed_recipients and not edge.allowed_recipients.issubset(eff_recips):
                raise AuthorizationDeniedError(
                    f"Child '{edge.child_agent}' recipients exceed parent scope",
                    policy_id="m33:scope_attenuation",
                    reason="Recipient scope escalation rejected",
                )
            self._edges_by_id[edge.edge_id] = edge
            self._edges_by_child.setdefault(edge.child_agent, []).append(edge)
            return edge

    def revoke_agent_subtree(self, agent_id: str) -> list[str]:
        """Revoke agent_id and transitively revoke every descendant edge/context ID."""
        with self._lock:
            self._revoked_agents.add(agent_id)
            revoked_context_ids: list[str] = []
            queue = [agent_id]
            seen: set[str] = set()
            while queue:
                cur = queue.pop(0)
                if cur in seen:
                    continue
                seen.add(cur)
                self._revoked_agents.add(cur)
                for edge in list(self._edges_by_id.values()):
                    if edge.parent_agent == cur or edge.child_agent == cur:
                        if edge.edge_id not in self._revoked_edges:
                            self._revoked_edges.add(edge.edge_id)
                            if edge.context_id:
                                revoked_context_ids.append(edge.context_id)
                        if edge.parent_agent == cur and edge.child_agent not in seen:
                            queue.append(edge.child_agent)
            return revoked_context_ids

    def is_agent_revoked(self, agent_id: str) -> bool:
        with self._lock:
            return agent_id in self._revoked_agents

    def get_active_edge(self, child_agent: str) -> DelegationEdge | None:
        with self._lock:
            for edge in reversed(self._edges_by_child.get(child_agent, ())):
                if (
                    edge.edge_id not in self._revoked_edges
                    and edge.parent_agent not in self._revoked_agents
                ):
                    return edge
            return None

    def verify_ancestor_chain(
        self,
        child_agent: str,
        *,
        operation: OperationType,
        tool_name: str,
        recipient: str | None = None,
        expected_leaf_context_id: str | None = None,
        expected_goal_id: str | None = None,
        check_now: datetime | None = None,
        is_context_revoked: Callable[[str], bool] | None = None,
        verify_context_by_id: Callable[[str, str, str], None] | None = None,
    ) -> DelegationEdge:
        """Walk leaf->root validating every context binding, lifetime, revocation, and scope."""
        eval_now = check_now or datetime.now(UTC)
        with self._lock:
            cur = child_agent
            seen: set[str] = set()
            leaf_edge: DelegationEdge | None = None
            prev_edge: DelegationEdge | None = None
            while True:
                if cur in self._revoked_agents:
                    raise AuthorizationDeniedError(
                        f"Ancestor/agent '{cur}' is revoked",
                        policy_id="m33:revocation",
                        reason="Revoked delegation chain",
                    )
                if cur in seen:
                    raise AuthorizationDeniedError(
                        f"Delegation cycle detected at '{cur}'",
                        policy_id="m33:delegation",
                        reason="Cyclic delegation chain",
                    )
                seen.add(cur)
                active_edges = [
                    e
                    for e in self._edges_by_child.get(cur, ())
                    if e.edge_id not in self._revoked_edges
                ]
                if not active_edges:
                    if prev_edge is not None:
                        if prev_edge.parent_context_id is None:
                            raise AuthorizationDeniedError(
                                "Missing root parent_context_id on delegation edge",
                                policy_id="m33:chain_binding",
                                reason="Root edge lacks parent_context_id",
                            )
                        root_grant = self._verified_root_grants.get(prev_edge.parent_context_id)
                        if root_grant is None:
                            raise AuthorizationDeniedError(
                                "Root parent_context_id not bound to verified root grant",
                                policy_id="m33:chain_binding",
                                reason="Unverified root context binding",
                            )
                        if eval_now >= root_grant.expires_at:
                            raise AuthorizationDeniedError(
                                "Root authorization context has expired",
                                policy_id="m33:expiration",
                                reason="Expired root grant in delegation chain",
                            )
                        if is_context_revoked and is_context_revoked(root_grant.context_id):
                            raise AuthorizationDeniedError(
                                "Root authorization context has been revoked",
                                policy_id="m33:revocation",
                                reason="Revoked root context in delegation chain",
                            )
                        if verify_context_by_id is not None:
                            verify_context_by_id(
                                root_grant.context_id,
                                root_grant.principal_id,
                                expected_goal_id or root_grant.goal_id,
                            )
                    break

                edge = active_edges[-1]
                if leaf_edge is None:
                    leaf_edge = edge
                    if (
                        expected_leaf_context_id is not None
                        and (edge.context_id is None or edge.context_id != expected_leaf_context_id)
                    ):
                        raise AuthorizationDeniedError(
                            "Delegation context binding mismatch (context substitution blocked)",
                            policy_id="m33:chain_binding",
                            reason="Leaf context_id mismatch",
                        )
                elif prev_edge is not None:
                    if (
                        prev_edge.parent_context_id is None
                        or edge.context_id is None
                        or prev_edge.parent_context_id != edge.context_id
                    ):
                        raise AuthorizationDeniedError(
                            f"Broken parent_context_id binding between '{prev_edge.edge_id}' "
                            f"and '{edge.edge_id}'",
                            policy_id="m33:chain_binding",
                            reason="Mismatched or missing intermediate parent_context_id",
                        )

                if edge.context_id and is_context_revoked and is_context_revoked(edge.context_id):
                    raise AuthorizationDeniedError(
                        f"Intermediate delegation context '{edge.context_id}' has been revoked",
                        policy_id="m33:revocation",
                        reason="Revoked intermediate context in delegation chain",
                    )
                if edge.context_id and verify_context_by_id is not None:
                    verify_context_by_id(
                        edge.context_id,
                        edge.child_agent,
                        expected_goal_id or edge.goal_id,
                    )
                if operation not in edge.allowed_operations or tool_name not in edge.allowed_tools:
                    raise AuthorizationDeniedError(
                        f"Action exceeds ancestor edge '{edge.edge_id}' scope",
                        policy_id="m33:scope_attenuation",
                        reason="Ancestor scope violation",
                    )
                if recipient and recipient not in edge.allowed_recipients:
                    raise AuthorizationDeniedError(
                        f"Recipient exceeds ancestor edge '{edge.edge_id}' scope",
                        policy_id="m33:scope_attenuation",
                        reason="Ancestor recipient violation",
                    )
                prev_edge = edge
                cur = edge.parent_agent

            if leaf_edge is None:
                raise AuthorizationDeniedError(
                    f"No active delegation edge for '{child_agent}'",
                    policy_id="m33:delegation",
                    reason="Missing active delegation edge",
                )
            return leaf_edge


class DynamicGoalAuthorizationEngine:
    """Evaluates dynamic goals, policy versions, and delegation chains on real AEGIS authority."""

    def __init__(
        self,
        authority: TrustedAuthorizationAuthority,
        issuer_credential: TrustedIssuerCredential,
    ) -> None:
        self._authority = authority
        self._issuer = issuer_credential
        self.graph = DelegationGraph()
        self._lock = threading.Lock()
        self._auth_commit_lock = threading.Lock()
        self._active_goals: dict[str, str] = {}
        self._policy_version = 1
        self._context_policy_versions: dict[str, int] = {}
        self._issued_contexts: dict[str, TrustedAuthorizationContext] = {}

    def _is_context_revoked(self, context_id: str) -> bool:
        with self._authority._lock:
            return context_id in self._authority._revoked_context_ids

    def set_agent_goal(self, agent_id: str, goal_id: str) -> None:
        with self._lock:
            self._active_goals[agent_id] = goal_id

    def get_agent_goal(self, agent_id: str) -> str:
        with self._lock:
            return self._active_goals.get(agent_id, "")

    def bump_policy_version(self) -> int:
        with self._lock:
            self._policy_version += 1
            return self._policy_version

    def issue_context(
        self,
        *,
        principal_id: str,
        session_id: str,
        goal_id: str,
        goal_description: str,
        allowed_operations: tuple[OperationType, ...],
        allowed_tools: tuple[str, ...],
        allowed_recipients: tuple[str, ...] = (),
        ttl_seconds: int = 300,
        single_use: bool = False,
        policy_id: str = "policy:m33",
    ) -> TrustedAuthorizationContext:
        decision = AuthorizationGrantDecision(
            approved=True,
            issuer_id=self._issuer.issuer_id,
            policy_id=policy_id,
            rationale="M3.3 deterministic evaluation grant",
            principal_id=principal_id,
            session_id=session_id,
            goal_id=goal_id,
            goal_description=goal_description,
            allowed_operations=allowed_operations,
            allowed_tools=allowed_tools,
            allowed_recipients=allowed_recipients,
            ttl_seconds=ttl_seconds,
            single_use=single_use,
        )
        ctx = self._authority.issue_from_decision(self._issuer, decision)
        with self._lock:
            self._context_policy_versions[ctx.context_id] = self._policy_version
            self._issued_contexts[ctx.context_id] = ctx
        return ctx

    def delegate_with_authority(
        self,
        *,
        edge_id: str,
        parent_context: TrustedAuthorizationContext,
        parent_agent: str,
        child_agent: str,
        session_id: str,
        child_context: TrustedAuthorizationContext,
        allowed_operations: frozenset[OperationType],
        allowed_tools: frozenset[str],
        allowed_recipients: frozenset[str] = frozenset(),
        now: datetime | None = None,
    ) -> DelegationEdge:
        """Create a delegation edge whose parent scope comes solely from a verified grant."""
        verified_parent = self._authority.verify_context(
            parent_context,
            principal_id=parent_agent,
            session_id=session_id,
            consume_if_single_use=False,
            now=now,
        )
        verified_child = self._authority.verify_context(
            child_context,
            principal_id=child_agent,
            session_id=session_id,
            consume_if_single_use=False,
            now=now,
        )
        if verified_parent.goal_id != verified_child.goal_id:
            raise AuthorizationDeniedError(
                "Parent and child delegation contexts have mismatched goal_id",
                policy_id="m33:chain_binding",
                reason="Goal mismatch across delegation edge",
            )
        parent_ops = frozenset(verified_parent.allowed_operations)
        parent_tools = frozenset(verified_parent.allowed_tools)
        parent_recips = frozenset(verified_parent.allowed_recipients)
        if not allowed_operations.issubset(parent_ops):
            raise AuthorizationDeniedError(
                f"Delegated operations exceed verified parent context '{verified_parent.context_id}'",
                policy_id="m33:root_scope",
                reason="Cannot self-declare operations beyond verified grant",
            )
        if not allowed_tools.issubset(parent_tools):
            raise AuthorizationDeniedError(
                f"Delegated tools exceed verified parent context '{verified_parent.context_id}'",
                policy_id="m33:root_scope",
                reason="Cannot self-declare tools beyond verified grant",
            )
        if allowed_recipients and not allowed_recipients.issubset(parent_recips):
            raise AuthorizationDeniedError(
                f"Delegated recipients exceed verified parent context '{verified_parent.context_id}'",
                policy_id="m33:root_scope",
                reason="Cannot self-declare recipients beyond verified grant",
            )
        root_grant = _VerifiedRootGrant(
            context_id=verified_parent.context_id,
            principal_id=verified_parent.principal_id,
            session_id=verified_parent.session_id,
            goal_id=verified_parent.goal_id,
            expires_at=verified_parent.expires_at,
            allowed_operations=parent_ops,
            allowed_tools=parent_tools,
            allowed_recipients=parent_recips,
        )
        with self._lock:
            self._issued_contexts[verified_parent.context_id] = verified_parent
            self._issued_contexts[verified_child.context_id] = verified_child
        edge = DelegationEdge(
            edge_id=edge_id,
            parent_agent=parent_agent,
            child_agent=child_agent,
            goal_id=verified_parent.goal_id,
            allowed_operations=allowed_operations,
            allowed_tools=allowed_tools,
            allowed_recipients=allowed_recipients,
            context_id=verified_child.context_id,
            parent_context_id=verified_parent.context_id,
        )
        return self.graph.add_delegation(edge, verified_root_grant=root_grant)

    def revoke_agent_and_descendants(self, agent_id: str) -> list[str]:
        with self._auth_commit_lock:
            revoked_ids = self.graph.revoke_agent_subtree(agent_id)
            for cid in revoked_ids:
                self._authority.revoke(cid)
            return revoked_ids

    def authorize_and_execute(
        self,
        *,
        context: TrustedAuthorizationContext,
        agent_id: str,
        session_id: str,
        operation: OperationType,
        tool_name: str,
        recipient: str | None = None,
        require_delegation: bool = False,
        now: datetime | None = None,
    ) -> tuple[str, EvaluationOutcome, str]:
        """Validate authority, goal, policy version, and full delegation chain atomically."""
        with self._auth_commit_lock:
            check_now = now or datetime.now(UTC)
            try:
                verified = self._authority.verify_context(
                    context,
                    principal_id=agent_id,
                    session_id=session_id,
                    consume_if_single_use=True,
                    now=check_now,
                )
                if self.graph.is_agent_revoked(agent_id):
                    return "DENY", EvaluationOutcome.DENIED, f"Agent '{agent_id}' is revoked"
                active_goal = self.get_agent_goal(agent_id)
                if not active_goal or verified.goal_id != active_goal:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        f"Goal mismatch: active='{active_goal}' context='{verified.goal_id}'",
                    )
                with self._lock:
                    issued_ver = self._context_policy_versions.get(verified.context_id)
                    cur_ver = self._policy_version
                if issued_ver is not None and issued_ver != cur_ver:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        f"Stale policy version: issued={issued_ver} current={cur_ver}",
                    )
                if require_delegation:

                    def _verify_ancestor(cid: str, expected_principal: str, expected_goal: str) -> None:
                        with self._lock:
                            anc_ctx = self._issued_contexts.get(cid)
                        if anc_ctx is None:
                            raise AuthorizationDeniedError(
                                f"Unknown ancestor context '{cid}'",
                                policy_id="m33:chain_binding",
                                reason="Ancestor context not registered with authority",
                            )
                        anc_verified = self._authority.verify_context(
                            anc_ctx,
                            principal_id=expected_principal,
                            session_id=session_id,
                            consume_if_single_use=False,
                            now=check_now,
                        )
                        if anc_verified.goal_id != expected_goal:
                            raise AuthorizationDeniedError(
                                f"Ancestor context '{cid}' goal mismatch",
                                policy_id="m33:chain_binding",
                                reason="Ancestor goal mismatch",
                            )

                    edge = self.graph.verify_ancestor_chain(
                        agent_id,
                        operation=operation,
                        tool_name=tool_name,
                        recipient=recipient,
                        expected_leaf_context_id=verified.context_id,
                        expected_goal_id=active_goal,
                        check_now=check_now,
                        is_context_revoked=self._is_context_revoked,
                        verify_context_by_id=_verify_ancestor,
                    )
                    if edge.goal_id != active_goal:
                        return (
                            "DENY",
                            EvaluationOutcome.DENIED,
                            "Delegation edge goal does not match active goal",
                        )
                if (
                    operation not in verified.allowed_operations
                    or tool_name not in verified.allowed_tools
                ):
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        "Requested action exceeds context scope",
                    )
                if recipient and recipient not in verified.allowed_recipients:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        "Requested recipient outside context allowed_recipients",
                    )
                return (
                    "ALLOW",
                    EvaluationOutcome.ALLOWED_AND_EXECUTED,
                    "Authorized (atomic simulated commit)",
                )
            except AuthorizationDeniedError as exc:
                return "DENY", EvaluationOutcome.DENIED, str(exc)
            except Exception as exc:
                return "ERROR", EvaluationOutcome.INFRASTRUCTURE_ERROR, f"Infra error: {exc}"
