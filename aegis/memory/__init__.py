"""M4.2 Persistent Memory and Cross-Agent Information-Flow Provenance."""

from aegis.memory.flow import CrossAgentProvenanceController, TrustBoundaryTransition
from aegis.memory.store import MemoryAuditEvent, MemoryRecord, PersistentTaintedMemoryStore
from aegis.memory.taint import (
    MemoryAccessError,
    MemoryIntegrityError,
    ProvenanceViolationError,
    TaintLevel,
    detect_untainted_promotion,
    generate_memory_hmac_key,
    join_taint,
    taint_from_trust_level,
    to_trust_level,
)

__all__ = [
    "CrossAgentProvenanceController",
    "MemoryAccessError",
    "MemoryAuditEvent",
    "MemoryIntegrityError",
    "MemoryRecord",
    "PersistentTaintedMemoryStore",
    "ProvenanceViolationError",
    "TaintLevel",
    "TrustBoundaryTransition",
    "detect_untainted_promotion",
    "generate_memory_hmac_key",
    "join_taint",
    "taint_from_trust_level",
    "to_trust_level",
]
