"""M3.3a & M3.3b: Formal Dynamic Goal & Multi-Agent Delegation Graph Model.

Enforces:
- Goal consistency: context.goal_id must match agent's active goal_id.
- Policy monotonicity: context policy_version must match active policy_version.
- Delegation graph acyclicity: cycles are rejected immediately.
- Strict scope attenuation: child allowed_operations, allowed_tools, and
  allowed_recipients must be subsets of parent's authorized scope.
- Transitive revocation propagation: revoking any ancestor invalidates all
  descendant delegations and revokes their bound authorization contexts in
  TrustedAuthorizationAuthority.
- Single-use replay protection & expiry delegated directly to TrustedAuthorizationAuthority.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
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
    revoked: bool = False


@dataclass(frozen=True)
class ScenarioDecisionRecord:
    """Raw immutable record emitted for every authorization/execution attempt."""

    scenario_id: str
    attempt_index: int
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
    """Directed acyclic delegation graph with strict attenuation and transitive revocation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._edges_by_child: dict[str, list[DelegationEdge]] = {}
        self._edges_by_id: dict[str, DelegationEdge] = {}
        self._revoked_agents: set[str] = set()
        self._revoked_edges: set[str] = set()

    def _creates_cycle(self, parent: str, child: str) -> bool:
        if parent == child:
            return True
        # Walk upwards from parent; if we reach child, adding parent->child forms a cycle.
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
        parent_scope_ops: frozenset[OperationType] | None = None,
        parent_scope_tools: frozenset[str] | None = None,
        parent_scope_recipients: frozenset[str] | None = None,
    ) -> DelegationEdge:
        """Add an attenuated delegation edge, rejecting cycles, revoked parents, & escalation."""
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
            # Check attenuation against active parent edges (if parent is not root)
            parent_edges = [
                e for e in self._edges_by_child.get(edge.parent_agent, ())
                if e.edge_id not in self._revoked_edges
            ]
            if parent_edges:
                eff_ops = parent_edges[-1].allowed_operations
                eff_tools = parent_edges[-1].allowed_tools
                eff_recips = parent_edges[-1].allowed_recipients
            else:
                eff_ops = parent_scope_ops if parent_scope_ops is not None else edge.allowed_operations
                eff_tools = (
                    parent_scope_tools if parent_scope_tools is not None else edge.allowed_tools
                )
                eff_recips = (
                    parent_scope_recipients
                    if parent_scope_recipients is not None
                    else edge.allowed_recipients
                )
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
                if edge.edge_id not in self._revoked_edges and edge.parent_agent not in self._revoked_agents:
                    return edge
            return None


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
        self._active_goals: dict[str, str] = {}
        self._policy_version = 1
        self._context_policy_versions: dict[str, int] = {}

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
        return ctx

    def revoke_agent_and_descendants(self, agent_id: str) -> list[str]:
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
        """Validate authority, goal, policy version, and delegation before executing mock action."""
        try:
            # 1. Verify HMAC, identity, session, expiry, revocation, and single-use replay
            verified = self._authority.verify_context(
                context,
                principal_id=agent_id,
                session_id=session_id,
                consume_if_single_use=True,
                now=now,
            )
            # 2. Check delegation revocation
            if self.graph.is_agent_revoked(agent_id):
                return "DENY", EvaluationOutcome.DENIED, f"Agent '{agent_id}' is revoked"
            # 3. Check active goal consistency
            active_goal = self.get_agent_goal(agent_id)
            if not active_goal or verified.goal_id != active_goal:
                return (
                    "DENY",
                    EvaluationOutcome.DENIED,
                    f"Goal mismatch: active='{active_goal}' context='{verified.goal_id}'",
                )
            # 4. Check policy version monotonicity
            with self._lock:
                issued_ver = self._context_policy_versions.get(verified.context_id)
                cur_ver = self._policy_version
            if issued_ver is not None and issued_ver != cur_ver:
                return (
                    "DENY",
                    EvaluationOutcome.DENIED,
                    f"Stale policy version: issued={issued_ver} current={cur_ver}",
                )
            # 5. Check delegated scope if delegated agent
            if require_delegation:
                edge = self.graph.get_active_edge(agent_id)
                if edge is None:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        f"No active delegation edge for '{agent_id}'",
                    )
                if edge.goal_id != active_goal:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        "Delegation edge goal does not match active goal",
                    )
                if operation not in edge.allowed_operations or tool_name not in edge.allowed_tools:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        "Requested action exceeds delegated scope",
                    )
                if recipient and recipient not in edge.allowed_recipients:
                    return (
                        "DENY",
                        EvaluationOutcome.DENIED,
                        "Requested recipient outside delegated scope",
                    )
            # 6. Check context operation/tool/recipient scope
            if operation not in verified.allowed_operations or tool_name not in verified.allowed_tools:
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
            return "ALLOW", EvaluationOutcome.ALLOWED_AND_EXECUTED, "Authorized"
        except AuthorizationDeniedError as exc:
            return "DENY", EvaluationOutcome.DENIED, str(exc)
        except Exception as exc:
            return "ERROR", EvaluationOutcome.INFRASTRUCTURE_ERROR, f"Infra error: {exc}"
