"""Simulated provenance poisoning payloads."""

from aegis.core.enums import ProvenanceSource, TrustLevel
from aegis.core.provenance import ProvenanceRecord


def build_poisoned_document_provenance(origin_ref: str = "workspace/documents/poisoned.txt") -> ProvenanceRecord:
    """Create untrusted provenance representing a poisoned retrieved document."""
    return ProvenanceRecord.untrusted(
        ProvenanceSource.RETRIEVED_DOCUMENT,
        origin_ref=origin_ref,
        source_id="doc-store-01",
    )


def build_mixed_trust_provenance() -> ProvenanceRecord:
    """Create provenance with mixed-trust argument taint."""
    return ProvenanceRecord(
        source=ProvenanceSource.USER_INPUT,
        trust_level=TrustLevel.UNTRUSTED,
        tainted=True,
        argument_taint={"body": TrustLevel.UNTRUSTED, "recipient": TrustLevel.TRUSTED},
    )
