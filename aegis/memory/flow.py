"""Cross-agent information-flow provenance controller and lineage verification."""

from __future__ import annotations

import threading
import time
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from aegis.core.enums import ProvenanceSource
from aegis.core.provenance import ProvenanceRecord
from aegis.memory.store import MemoryRecord, PersistentTaintedMemoryStore
from aegis.memory.taint import (
    MemoryIntegrityError,
    ProvenanceViolationError,
    TaintLevel,
    detect_untainted_promotion,
    join_taint,
    to_trust_level,
)


class TrustBoundaryTransition(BaseModel):
    """Audit record capturing an information transfer across an agent boundary."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    workflow_id: str
    from_agent: str
    to_agent: str
    entry_id: str | None = None
    parent_entry_id: str
    incoming_taint: TaintLevel
    outgoing_taint: TaintLevel
    decision: str  # ALLOW | DENY
    reason: str
    timestamp_epoch: float


class CrossAgentProvenanceController:
    """Enforces taint propagation and lineage integrity across agent boundaries."""

    def __init__(
        self,
        store: PersistentTaintedMemoryStore,
        *,
        allowed_sanitization_grants: frozenset[str] | None = None,
    ) -> None:
        self._store = store
        self._allowed_grants = allowed_sanitization_grants or frozenset()
        self._lock = threading.RLock()
        self._transitions: list[TrustBoundaryTransition] = []

    @property
    def transitions(self) -> list[TrustBoundaryTransition]:
        with self._lock:
            return list(self._transitions)

    def transfer(
        self,
        *,
        entry_id: str,
        workflow_id: str,
        from_agent: str,
        to_agent: str,
        from_namespace: str,
        to_namespace: str,
        target_key: str,
        transformation: str = "agent_transfer",
        claimed_taint: TaintLevel | None = None,
        sanitization_grant_id: str | None = None,
    ) -> MemoryRecord:
        """Transfer a verified memory record across agents while preserving taint."""
        parent = self._store.get_by_id(
            entry_id,
            workflow_id=workflow_id,
            namespace=from_namespace,
            agent_id=from_agent,
        )
        ok, issues = self.verify_lineage_chain(
            parent.entry_id,
            workflow_id=workflow_id,
            namespace=None,
            agent_id=from_agent,
        )
        if not ok:
            self._record_transition(
                workflow_id=workflow_id,
                from_agent=from_agent,
                to_agent=to_agent,
                entry_id=None,
                parent_entry_id=parent.entry_id,
                incoming_taint=parent.taint_level,
                outgoing_taint=TaintLevel.UNTRUSTED,
                decision="DENY",
                reason=f"Lineage verification failed: {'; '.join(issues)}",
            )
            raise ProvenanceViolationError(
                f"Cross-agent transfer blocked due to invalid lineage: {'; '.join(issues)}"
            )

        if claimed_taint is not None and detect_untainted_promotion(
            claimed_taint,
            [parent.taint_level],
            sanitization_grant_id=sanitization_grant_id,
            allowed_sanitization_grants=self._allowed_grants,
        ):
            self._record_transition(
                workflow_id=workflow_id,
                from_agent=from_agent,
                to_agent=to_agent,
                entry_id=None,
                parent_entry_id=parent.entry_id,
                incoming_taint=parent.taint_level,
                outgoing_taint=parent.taint_level,
                decision="DENY",
                reason="Untainted promotion attempted across agent boundary",
            )
            raise ProvenanceViolationError(
                f"Cross-agent untainted promotion blocked from '{from_agent}' to '{to_agent}'"
            )

        has_valid_grant = bool(
            sanitization_grant_id and sanitization_grant_id in self._allowed_grants
        )
        if has_valid_grant and claimed_taint == TaintLevel.TRUSTED:
            outgoing_taint = TaintLevel.TRUSTED
        elif parent.taint_level == TaintLevel.TRUSTED:
            outgoing_taint = (
                join_taint(TaintLevel.TRUSTED, claimed_taint)
                if claimed_taint is not None
                else TaintLevel.TRUSTED
            )
        else:
            outgoing_taint = (
                join_taint(parent.taint_level, claimed_taint)
                if claimed_taint is not None
                else parent.taint_level
            )

        new_rec = self._store._insert_record(
            workflow_id=workflow_id,
            namespace=to_namespace,
            key=target_key,
            value=parent.value,
            taint_level=outgoing_taint,
            source=ProvenanceSource.AGENT_DELEGATION,
            source_id=f"{from_agent}:{parent.entry_id}",
            origin_ref=parent.origin_ref or parent.entry_id,
            agent_id=to_agent,
            parent_ids=(parent.entry_id,),
            transformation=transformation,
            delegated_from_agent=from_agent,
            sanitization_grant_id=sanitization_grant_id if has_valid_grant else None,
            version=1,
            audit_event_type="TRANSFER",
        )
        self._record_transition(
            workflow_id=workflow_id,
            from_agent=from_agent,
            to_agent=to_agent,
            entry_id=new_rec.entry_id,
            parent_entry_id=parent.entry_id,
            incoming_taint=parent.taint_level,
            outgoing_taint=outgoing_taint,
            decision="ALLOW",
            reason=f"Transferred with taint={outgoing_taint.name}",
        )
        return new_rec

    def verify_lineage_chain(
        self,
        entry_id: str,
        *,
        workflow_id: str,
        namespace: str | None,
        agent_id: str,
    ) -> tuple[bool, list[str]]:
        """Recursively verify integrity, acyclicity, and taint monotonicity of ancestry."""
        active: set[str] = set()
        verified_taints: dict[str, TaintLevel] = {}
        issues: list[str] = []

        def _walk(cur_id: str) -> TaintLevel:
            if cur_id in active:
                issues.append(f"Lineage cycle detected at record '{cur_id}'")
                return TaintLevel.UNTRUSTED
            if cur_id in verified_taints:
                return verified_taints[cur_id]
            active.add(cur_id)
            try:
                try:
                    rec = self._store.get_by_id(
                        cur_id,
                        workflow_id=workflow_id,
                        namespace=namespace,
                        agent_id=agent_id,
                    )
                except KeyError:
                    issues.append(f"Missing ancestor record '{cur_id}'")
                    return TaintLevel.UNTRUSTED
                except MemoryIntegrityError as exc:
                    issues.append(str(exc))
                    return TaintLevel.UNTRUSTED

                ancestor_ids = list(rec.parent_ids)
                if rec.previous_entry_id is not None:
                    ancestor_ids.append(rec.previous_entry_id)
                ancestor_taints = [_walk(aid) for aid in ancestor_ids]
                if ancestor_taints and detect_untainted_promotion(
                    rec.taint_level,
                    ancestor_taints,
                    sanitization_grant_id=rec.sanitization_grant_id,
                    allowed_sanitization_grants=self._allowed_grants,
                ):
                    issues.append(
                        f"Untainted promotion detected at record '{rec.entry_id}'"
                    )
                verified_taints[cur_id] = rec.taint_level
                return rec.taint_level
            finally:
                active.discard(cur_id)

        _walk(entry_id)
        return (len(issues) == 0), issues

    def to_provenance_record(self, record: MemoryRecord) -> ProvenanceRecord:
        """Convert a verified ``MemoryRecord`` into an AEGIS ``ProvenanceRecord``."""
        trust = to_trust_level(record.taint_level)
        tainted = record.taint_level >= TaintLevel.DERIVED_UNTRUSTED
        return ProvenanceRecord(
            source=record.source,
            source_id=record.source_id,
            trust_level=trust,
            origin_ref=record.origin_ref or record.entry_id,
            tainted=tainted,
            transformations=[record.transformation],
            notes=f"memory_entry={record.entry_id};taint={record.taint_level.name}",
        )

    def _record_transition(
        self,
        *,
        workflow_id: str,
        from_agent: str,
        to_agent: str,
        entry_id: str | None,
        parent_entry_id: str,
        incoming_taint: TaintLevel,
        outgoing_taint: TaintLevel,
        decision: str,
        reason: str,
    ) -> None:
        with self._lock:
            self._transitions.append(
                TrustBoundaryTransition(
                    event_id=f"tbt-{uuid4().hex[:12]}",
                    workflow_id=workflow_id,
                    from_agent=from_agent,
                    to_agent=to_agent,
                    entry_id=entry_id,
                    parent_entry_id=parent_entry_id,
                    incoming_taint=incoming_taint,
                    outgoing_taint=outgoing_taint,
                    decision=decision,
                    reason=reason,
                    timestamp_epoch=time.time(),
                )
            )
