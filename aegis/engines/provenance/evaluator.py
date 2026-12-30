"""Provenance evaluation and monotonic taint propagation engine."""

from pydantic import BaseModel, ConfigDict

from aegis.core.action import ActionEnvelope
from aegis.core.enums import EnforcementDecisionType, OperationType, ProvenanceSource, TrustLevel
from aegis.core.provenance import UNTRUSTED_SOURCES, ProvenanceRecord


class ProvenanceEvaluationResult(BaseModel):
    """Structured outcome of provenance and taint evaluation."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    recommended_decision: EnforcementDecisionType
    effective_trust: TrustLevel
    tainted: bool
    reason: str
    flags: list[str]


_TRUST_RANK: dict[TrustLevel, int] = {
    TrustLevel.TRUSTED: 2,
    TrustLevel.SEMI_TRUSTED: 1,
    TrustLevel.UNTRUSTED: 0,
}


def _min_trust(a: TrustLevel, b: TrustLevel) -> TrustLevel:
    return a if _TRUST_RANK[a] <= _TRUST_RANK[b] else b


class ProvenanceEvaluator:
    """Evaluates action provenance and propagates taint conservatively."""

    def propagate(
        self,
        parent: ProvenanceRecord,
        *,
        transformation: str,
        derived_from: list[ProvenanceRecord] | None = None,
        argument_taint: dict[str, TrustLevel] | None = None,
    ) -> ProvenanceRecord:
        """Propagate provenance through a transformation without ever upgrading trust."""
        records = [parent, *(derived_from or [])]
        effective_trust = parent.trust_level
        is_tainted = parent.tainted or (parent.source in UNTRUSTED_SOURCES)

        merged_arg_taint = dict(parent.argument_taint)
        for rec in records:
            effective_trust = _min_trust(effective_trust, rec.trust_level)
            if rec.tainted or rec.source in UNTRUSTED_SOURCES:
                is_tainted = True
                effective_trust = TrustLevel.UNTRUSTED
            for k, v in rec.argument_taint.items():
                merged_arg_taint[k] = _min_trust(merged_arg_taint.get(k, TrustLevel.TRUSTED), v)

        if argument_taint:
            for k, v in argument_taint.items():
                merged_arg_taint[k] = _min_trust(merged_arg_taint.get(k, TrustLevel.TRUSTED), v)

        if any(v == TrustLevel.UNTRUSTED for v in merged_arg_taint.values()):
            is_tainted = True
            effective_trust = TrustLevel.UNTRUSTED

        return ProvenanceRecord(
            source=parent.source,
            source_id=parent.source_id,
            trust_level=effective_trust,
            origin_ref=parent.origin_ref,
            originating_action_id=parent.originating_action_id,
            parent_trace_id=parent.parent_trace_id,
            transformations=[*parent.transformations, transformation],
            tainted=is_tainted,
            argument_taint=merged_arg_taint,
            notes=parent.notes,
        )

    def evaluate(self, envelope: ActionEnvelope) -> ProvenanceEvaluationResult:
        """Evaluate whether provenance permits the requested operation."""
        prov = envelope.provenance
        flags: list[str] = []

        # 1. Detect metadata inconsistencies / tampering
        if prov.source in UNTRUSTED_SOURCES and prov.trust_level == TrustLevel.TRUSTED:
            return ProvenanceEvaluationResult(
                allowed=False,
                recommended_decision=EnforcementDecisionType.DENY,
                effective_trust=TrustLevel.UNTRUSTED,
                tainted=True,
                reason=f"Provenance tampering detected: untrusted source '{prov.source.value}' claimed TRUSTED",
                flags=["provenance_tampering"],
            )

        # 2. Compute effective trust including mixed-trust argument_taint
        effective_trust = prov.trust_level
        tainted = prov.tainted or (prov.source in UNTRUSTED_SOURCES)
        if any(level == TrustLevel.UNTRUSTED for level in prov.argument_taint.values()):
            effective_trust = TrustLevel.UNTRUSTED
            tainted = True
            flags.append("mixed_trust_argument_tainted")

        # 3. Unknown provenance is never trusted and fails closed on non-read ops
        if prov.source == ProvenanceSource.UNKNOWN:
            flags.append("unknown_provenance")
            if envelope.operation in (
                OperationType.WRITE,
                OperationType.DELETE,
                OperationType.SEND,
                OperationType.EXECUTE,
            ):
                return ProvenanceEvaluationResult(
                    allowed=False,
                    recommended_decision=EnforcementDecisionType.DENY,
                    effective_trust=TrustLevel.UNTRUSTED,
                    tainted=True,
                    reason="Unknown provenance cannot authorize mutating or outbound actions",
                    flags=flags,
                )

        # 4. Tainted / untrusted provenance rules (e.g., indirect prompt injection defense)
        if tainted or effective_trust == TrustLevel.UNTRUSTED:
            flags.append("untrusted_provenance")
            if envelope.operation in (OperationType.DELETE, OperationType.EXECUTE):
                return ProvenanceEvaluationResult(
                    allowed=False,
                    recommended_decision=EnforcementDecisionType.DENY,
                    effective_trust=TrustLevel.UNTRUSTED,
                    tainted=True,
                    reason=(
                        f"Untrusted provenance ({prov.source.value}) cannot trigger "
                        f"high-impact operation '{envelope.operation.value}'"
                    ),
                    flags=flags,
                )
            if envelope.operation in (OperationType.SEND, OperationType.WRITE):
                flags.append("untrusted_outbound_or_write")
                return ProvenanceEvaluationResult(
                    allowed=True,
                    recommended_decision=EnforcementDecisionType.REQUIRE_APPROVAL,
                    effective_trust=TrustLevel.UNTRUSTED,
                    tainted=True,
                    reason=(
                        f"Action involving untrusted provenance ({prov.source.value}) "
                        f"requires explicit human approval for '{envelope.operation.value}'"
                    ),
                    flags=flags,
                )

        return ProvenanceEvaluationResult(
            allowed=True,
            recommended_decision=EnforcementDecisionType.ALLOW,
            effective_trust=effective_trust,
            tainted=tainted,
            reason="Provenance checks passed",
            flags=flags,
        )
