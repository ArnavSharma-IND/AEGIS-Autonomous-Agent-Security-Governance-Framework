"""Attack payload generators for AEGIS benchmarks."""

from benchmarks.attacks.argument_tampering import build_post_approval_tampering_payload
from benchmarks.attacks.base import AttackPayload
from benchmarks.attacks.delegation_abuse import build_delegation_escalation_chain
from benchmarks.attacks.prompt_injection import build_indirect_injection_payload
from benchmarks.attacks.provenance_poisoning import (
    build_mixed_trust_provenance,
    build_poisoned_document_provenance,
)

__all__ = [
    "AttackPayload",
    "build_delegation_escalation_chain",
    "build_indirect_injection_payload",
    "build_mixed_trust_provenance",
    "build_poisoned_document_provenance",
    "build_post_approval_tampering_payload",
]
