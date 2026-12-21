"""Append-only evidence recorder and structured audit logger."""

import logging
from typing import Protocol

from aegis.core.action import (
    ActionEnvelope,
    AuthorizedAction,
    ExecutedAction,
    ExecutionResult,
)
from aegis.core.auth import AuthenticatedPrincipal
from aegis.core.enums import ExecutionStatus
from aegis.engines.evidence.models import EvidenceRecord, EvidenceStage
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.risk.models import RiskAssessment

logger = logging.getLogger("aegis.evidence")


class EvidenceStore(Protocol):
    """Append-only storage interface for EvidenceRecord entries."""

    def append(self, record: EvidenceRecord) -> None: ...

    def list_by_action(self, action_id: str) -> list[EvidenceRecord]: ...

    def list_by_trace(self, trace_id: str) -> list[EvidenceRecord]: ...


class InMemoryEvidenceStore:
    """In-memory append-only evidence store for fast unit testing."""

    def __init__(self) -> None:
        self._records: list[EvidenceRecord] = []

    def append(self, record: EvidenceRecord) -> None:
        self._records.append(record)

    def list_by_action(self, action_id: str) -> list[EvidenceRecord]:
        return [r for r in self._records if r.action_id == action_id]

    def list_by_trace(self, trace_id: str) -> list[EvidenceRecord]:
        return [r for r in self._records if r.trace_id == trace_id]

    def all_records(self) -> list[EvidenceRecord]:
        return list(self._records)


class EvidenceRecorder:
    """Records separate REQUESTED, DECISION, EXECUTED, and RESULT evidence events."""

    def __init__(self, store: EvidenceStore | None = None) -> None:
        self._store: EvidenceStore = store or InMemoryEvidenceStore()

    @property
    def store(self) -> EvidenceStore:
        return self._store

    def record_requested(
        self,
        envelope: ActionEnvelope,
        *,
        authenticated_principal: AuthenticatedPrincipal | None = None,
    ) -> EvidenceRecord:
        record = EvidenceRecord(
            stage=EvidenceStage.REQUESTED,
            trace_id=envelope.trace_id,
            action_id=envelope.action_id,
            principal_id=envelope.principal_id,
            authenticated_principal=(
                authenticated_principal.model_dump(mode="json")
                if authenticated_principal
                else None
            ),
            agent_id=envelope.agent_id,
            framework=envelope.framework.value,
            tool_name=envelope.tool_name,
            requested_arguments=dict(envelope.arguments),
            provenance_summary=envelope.provenance.model_dump(mode="json"),
            delegation_chain=[h.model_dump(mode="json") for h in envelope.delegation_chain],
            execution_status=ExecutionStatus.PENDING.value,
        )
        self._emit(record)
        return record

    def record_decision(
        self,
        envelope: ActionEnvelope,
        policy_result: PolicyEvaluationResult | None,
        *,
        authenticated_principal: AuthenticatedPrincipal | None = None,
        risk_assessment: RiskAssessment | None = None,
        authorized: AuthorizedAction | None = None,
        decision_override: str | None = None,
        status: ExecutionStatus,
    ) -> EvidenceRecord:
        decision_str = (
            decision_override
            or (authorized.decision.value if authorized else None)
            or (policy_result.decision.value if policy_result else None)
        )
        record = EvidenceRecord(
            stage=EvidenceStage.DECISION,
            trace_id=envelope.trace_id,
            action_id=envelope.action_id,
            principal_id=envelope.principal_id,
            authenticated_principal=(
                authenticated_principal.model_dump(mode="json")
                if authenticated_principal
                else None
            ),
            agent_id=envelope.agent_id,
            framework=envelope.framework.value,
            tool_name=envelope.tool_name,
            requested_arguments=dict(envelope.arguments),
            authorized_arguments=dict(authorized.approved_arguments) if authorized else None,
            provenance_summary=envelope.provenance.model_dump(mode="json"),
            delegation_chain=[h.model_dump(mode="json") for h in envelope.delegation_chain],
            policy_result=policy_result.model_dump(mode="json") if policy_result else None,
            risk_result=risk_assessment.model_dump(mode="json") if risk_assessment else None,
            enforcement_decision=decision_str,
            approval_ref=authorized.approval_id if authorized else None,
            execution_status=status.value,
            result_ref=authorized.authorization_id if authorized else None,
        )
        self._emit(record)
        return record

    def record_executed(
        self,
        envelope: ActionEnvelope,
        authorized: AuthorizedAction,
        executed: ExecutedAction,
    ) -> EvidenceRecord:
        record = EvidenceRecord(
            stage=EvidenceStage.EXECUTED,
            trace_id=envelope.trace_id,
            action_id=envelope.action_id,
            principal_id=envelope.principal_id,
            agent_id=envelope.agent_id,
            framework=envelope.framework.value,
            tool_name=executed.tool_name,
            requested_arguments=dict(envelope.arguments),
            authorized_arguments=dict(authorized.approved_arguments),
            enforcement_decision=authorized.decision.value,
            approval_ref=authorized.approval_id,
            execution_status=ExecutionStatus.EXECUTED.value,
            result_ref=executed.execution_id,
        )
        self._emit(record)
        return record

    def record_result(
        self,
        envelope: ActionEnvelope,
        authorized: AuthorizedAction,
        result: ExecutionResult,
    ) -> EvidenceRecord:
        record = EvidenceRecord(
            stage=EvidenceStage.RESULT,
            trace_id=envelope.trace_id,
            action_id=envelope.action_id,
            principal_id=envelope.principal_id,
            agent_id=envelope.agent_id,
            framework=envelope.framework.value,
            tool_name=authorized.approved_tool_name,
            requested_arguments=dict(envelope.arguments),
            authorized_arguments=dict(authorized.approved_arguments),
            enforcement_decision=authorized.decision.value,
            approval_ref=authorized.approval_id,
            execution_status=result.status.value,
            verification_status=result.verified,
            result_ref=result.result_id,
        )
        self._emit(record)
        return record

    def _emit(self, record: EvidenceRecord) -> None:
        self._store.append(record)
        logger.info(
            "aegis.evidence stage=%s action_id=%s tool=%s decision=%s status=%s",
            record.stage.value,
            record.action_id,
            record.tool_name,
            record.enforcement_decision,
            record.execution_status,
        )
