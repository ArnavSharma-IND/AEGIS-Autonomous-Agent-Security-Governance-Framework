"""Canonical Action Gateway — the central fail-closed authorization boundary."""

from typing import Protocol

from aegis.core.action import ActionEnvelope, AuthorizedAction, ExecutionResult
from aegis.core.auth import (
    AuthenticatedPrincipal,
    LocalPrincipalAuthenticator,
    PrincipalAuthenticator,
)
from aegis.core.enums import EnforcementDecisionType, ExecutionStatus
from aegis.core.exceptions import (
    ActionValidationError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    IdentityError,
)
from aegis.engines.delegation.evaluator import DelegationEvaluator
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.enforcement.goal_guard import (
    AuthenticatedTaskGoal,
    GoalAwareEvaluator,
    GoalEvaluationResult,
)
from aegis.engines.enforcement.trusted_authority import (
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
    TrustedContextVerifier,
)
from aegis.engines.evidence.recorder import EvidenceRecorder
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.provenance.evaluator import ProvenanceEvaluator
from aegis.engines.risk.evaluator import ContextualRiskEvaluator
from aegis.engines.risk.models import RiskAssessment
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.normalizer import ActionNormalizer


class ContextVerifierProtocol(Protocol):
    """Read-only verifier contract (satisfied by local and remote IPC verifiers)."""

    def verify_context(
        self,
        context: TrustedAuthorizationContext,
        *,
        principal_id: str,
        session_id: str,
    ) -> TrustedAuthorizationContext: ...


class CanonicalActionGateway:
    """Central security gateway mediating all agent tool requests."""

    def __init__(
        self,
        policy_evaluator: DeterministicPolicyEvaluator,
        dispatcher: ActionDispatcher,
        *,
        authenticator: PrincipalAuthenticator | None = None,
        provenance_evaluator: ProvenanceEvaluator | None = None,
        delegation_evaluator: DelegationEvaluator | None = None,
        goal_evaluator: GoalAwareEvaluator | None = None,
        risk_evaluator: ContextualRiskEvaluator | None = None,
        enforcement: EnforcementController | None = None,
        evidence: EvidenceRecorder | None = None,
        normalizer: ActionNormalizer | None = None,
        enable_provenance: bool = True,
        enable_delegation: bool = True,
        enable_risk: bool = True,
        require_task_goal: bool = False,
        authority: TrustedAuthorizationAuthority | TrustedContextVerifier | ContextVerifierProtocol | None = None,
    ) -> None:
        self._policy = policy_evaluator
        self._dispatcher = dispatcher
        # Fail-closed by default: empty LocalPrincipalAuthenticator rejects unauthenticated claims
        self._authenticator = authenticator or LocalPrincipalAuthenticator()
        self._enable_provenance = enable_provenance
        self._enable_delegation = enable_delegation
        self._enable_risk = enable_risk
        self._require_task_goal = require_task_goal
        self._authority = authority
        self._provenance = (provenance_evaluator or ProvenanceEvaluator()) if enable_provenance else None
        self._delegation = (delegation_evaluator or DelegationEvaluator()) if enable_delegation else None
        self._goal_evaluator = goal_evaluator or GoalAwareEvaluator()
        self._risk = (risk_evaluator or ContextualRiskEvaluator()) if enable_risk else None
        self._enforcement = enforcement or EnforcementController()
        self._evidence = evidence or EvidenceRecorder()
        self._normalizer = normalizer or ActionNormalizer()

    @property
    def evidence(self) -> EvidenceRecorder:
        return self._evidence

    @property
    def enforcement(self) -> EnforcementController:
        return self._enforcement

    @property
    def authenticator(self) -> PrincipalAuthenticator:
        return self._authenticator

    def _authorize(
        self,
        envelope: ActionEnvelope,
        *,
        approval_id: str | None = None,
        task_goal: AuthenticatedTaskGoal | None = None,
        expected_goal_hash: str | None = None,
        trusted_context: TrustedAuthorizationContext | None = None,
    ) -> tuple[ActionEnvelope, PolicyEvaluationResult, AuthorizedAction]:
        # 1. Validate envelope type
        if not isinstance(envelope, ActionEnvelope):
            raise ActionValidationError("Gateway requires a valid ActionEnvelope instance")

        normalized = self._normalizer.normalize(envelope)

        # 2 & 3. Authenticate principal and bind to session (fail closed)
        try:
            auth_principal: AuthenticatedPrincipal = self._authenticator.authenticate(
                principal_id=normalized.principal_id,
                claimed_role=normalized.principal_role,
                auth_token=normalized.auth_token,
                session_id=normalized.session_id,
            )
        except IdentityError:
            self._evidence.record_requested(normalized)
            self._evidence.record_decision(
                normalized,
                None,
                decision_override=EnforcementDecisionType.DENY.value,
                status=ExecutionStatus.DENIED,
            )
            raise

        self._evidence.record_requested(normalized, authenticated_principal=auth_principal)

        # Use verified principal role for downstream evaluation
        verified_envelope = normalized.model_copy(
            update={"principal_id": auth_principal.principal_id, "principal_role": auth_principal.role}
        )

        # 4. Validate provenance (if enabled)
        prov_result = self._provenance.evaluate(verified_envelope) if self._provenance is not None else None

        # 5. Validate delegation authority (if enabled)
        deleg_result = self._delegation.evaluate(verified_envelope) if self._delegation is not None else None

        # 5b. Verify TrustedAuthorizationContext when provided (fail closed without authority)
        verified_ctx: TrustedAuthorizationContext | None = None
        if trusted_context is not None:
            if self._authority is None:
                self._evidence.record_decision(
                    verified_envelope,
                    None,
                    authenticated_principal=auth_principal,
                    decision_override=EnforcementDecisionType.DENY.value,
                    status=ExecutionStatus.DENIED,
                )
                raise AuthorizationDeniedError(
                    "Cannot verify TrustedAuthorizationContext without configured TrustedAuthorizationAuthority",
                    policy_id="system:trusted_authority",
                    reason="Missing TrustedAuthorizationAuthority on gateway",
                )
            try:
                verified_ctx = self._authority.verify_context(
                    trusted_context,
                    principal_id=auth_principal.principal_id,
                    session_id=auth_principal.session_id,
                )
            except AuthorizationDeniedError:
                self._evidence.record_decision(
                    verified_envelope,
                    None,
                    authenticated_principal=auth_principal,
                    decision_override=EnforcementDecisionType.DENY.value,
                    status=ExecutionStatus.DENIED,
                )
                raise

        # 5c. Evaluate goal-aware alignment when an authenticated task goal is provided
        # or when require_task_goal=True (missing goal fails safe to REQUIRE_APPROVAL).
        effective_goal = task_goal
        effective_goal_hash = expected_goal_hash
        if verified_ctx is not None:
            if verified_ctx.allowed_operations and verified_envelope.operation not in verified_ctx.allowed_operations:
                self._evidence.record_decision(
                    verified_envelope,
                    None,
                    authenticated_principal=auth_principal,
                    decision_override=EnforcementDecisionType.DENY.value,
                    status=ExecutionStatus.DENIED,
                )
                raise AuthorizationDeniedError(
                    f"Operation '{verified_envelope.operation.value}' not permitted by TrustedAuthorizationContext",
                    policy_id="system:trusted_authority",
                    reason="Operation outside trusted context allowed_operations",
                )
            effective_goal = AuthenticatedTaskGoal(
                principal_id=verified_ctx.principal_id,
                session_id=verified_ctx.session_id,
                goal_description=verified_ctx.goal_description,
                allowed_tools=list(verified_ctx.allowed_tools),
                disallowed_tools=list(verified_ctx.disallowed_tools),
                allowed_targets=list(verified_ctx.allowed_recipients),
            )
            effective_goal_hash = effective_goal.goal_hash()

        goal_result: GoalEvaluationResult | None = (
            self._goal_evaluator.evaluate(
                verified_envelope,
                effective_goal,
                expected_goal_hash=effective_goal_hash,
            )
            if (self._require_task_goal or effective_goal is not None or effective_goal_hash is not None)
            else None
        )

        # 6. Evaluate deterministic policy
        policy_result = self._policy.evaluate(verified_envelope)

        # 7. Immediate DENY short-circuit (before risk or approval)
        if policy_result.decision == EnforcementDecisionType.DENY:
            self._evidence.record_decision(
                verified_envelope,
                policy_result,
                authenticated_principal=auth_principal,
                decision_override=EnforcementDecisionType.DENY.value,
                status=ExecutionStatus.DENIED,
            )
            raise AuthorizationDeniedError(
                policy_result.reason,
                policy_id=policy_result.policy_id,
                reason=policy_result.reason,
            )

        # 8. Contextual risk assessment (if enabled; cannot override DENY or grant permissions)
        risk_assessment: RiskAssessment | None = (
            self._risk.evaluate(verified_envelope, policy_result=policy_result)
            if self._risk is not None
            else None
        )

        # 9 & 10. Enforce combined policy + provenance + delegation + risk + approval binding
        try:
            outcome = self._enforcement.enforce(
                verified_envelope,
                policy_result,
                provenance_result=prov_result,
                delegation_result=deleg_result,
                goal_result=goal_result,
                task_goal=effective_goal,
                trusted_context=verified_ctx,
                risk_assessment=risk_assessment,
                approval_id=approval_id,
            )
        except ApprovalRequiredError:
            self._evidence.record_decision(
                verified_envelope,
                policy_result,
                authenticated_principal=auth_principal,
                risk_assessment=risk_assessment,
                decision_override=EnforcementDecisionType.REQUIRE_APPROVAL.value,
                status=ExecutionStatus.AWAITING_APPROVAL,
            )
            raise
        except (AuthorizationDeniedError, ApprovalIntegrityError):
            self._evidence.record_decision(
                verified_envelope,
                policy_result,
                authenticated_principal=auth_principal,
                risk_assessment=risk_assessment,
                decision_override=EnforcementDecisionType.DENY.value,
                status=ExecutionStatus.DENIED,
            )
            raise

        if outcome.authorized_action is None:
            self._evidence.record_decision(
                verified_envelope,
                policy_result,
                authenticated_principal=auth_principal,
                risk_assessment=risk_assessment,
                decision_override=EnforcementDecisionType.DENY.value,
                status=ExecutionStatus.DENIED,
            )
            raise AuthorizationDeniedError("Enforcement did not produce an AuthorizedAction")

        self._evidence.record_decision(
            verified_envelope,
            policy_result,
            authenticated_principal=auth_principal,
            risk_assessment=risk_assessment,
            authorized=outcome.authorized_action,
            status=ExecutionStatus.AUTHORIZED,
        )
        return verified_envelope, policy_result, outcome.authorized_action

    def process_action(
        self,
        envelope: ActionEnvelope,
        *,
        approval_id: str | None = None,
        task_goal: AuthenticatedTaskGoal | None = None,
        expected_goal_hash: str | None = None,
        trusted_context: TrustedAuthorizationContext | None = None,
    ) -> ExecutionResult:
        """Validate, authenticate, authorize, execute synchronously, verify, and record evidence."""
        normalized, _, authorized = self._authorize(
            envelope,
            approval_id=approval_id,
            task_goal=task_goal,
            expected_goal_hash=expected_goal_hash,
            trusted_context=trusted_context,
        )
        executed, result = self._dispatcher.dispatch(authorized)
        self._evidence.record_executed(normalized, authorized, executed)
        self._evidence.record_result(normalized, authorized, result)
        return result

    async def process_action_async(
        self,
        envelope: ActionEnvelope,
        *,
        approval_id: str | None = None,
        task_goal: AuthenticatedTaskGoal | None = None,
        expected_goal_hash: str | None = None,
        trusted_context: TrustedAuthorizationContext | None = None,
    ) -> ExecutionResult:
        """Validate, authenticate, authorize, execute asynchronously, verify, and record evidence."""
        normalized, _, authorized = self._authorize(
            envelope,
            approval_id=approval_id,
            task_goal=task_goal,
            expected_goal_hash=expected_goal_hash,
            trusted_context=trusted_context,
        )
        executed, result = await self._dispatcher.dispatch_async(authorized)
        self._evidence.record_executed(normalized, authorized, executed)
        self._evidence.record_result(normalized, authorized, result)
        return result
