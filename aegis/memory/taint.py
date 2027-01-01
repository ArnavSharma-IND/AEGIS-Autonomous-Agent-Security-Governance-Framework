"""Taint join-semilattice and provenance promotion checks for M4.2."""

from __future__ import annotations

import os
from collections.abc import Sequence
from enum import IntEnum

from aegis.core.enums import ProvenanceSource, TrustLevel
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.core.provenance import UNTRUSTED_SOURCES


class TaintLevel(IntEnum):
    """Monotonic taint lattice where higher numeric values indicate lower trust.

    ``TRUSTED (0) < DERIVED_UNTRUSTED (1) < UNTRUSTED (2)``
    """

    TRUSTED = 0
    DERIVED_UNTRUSTED = 1
    UNTRUSTED = 2


class MemoryIntegrityError(ExecutionBoundaryError):
    """Raised when a persisted memory record fails HMAC integrity verification."""


class MemoryAccessError(ExecutionBoundaryError):
    """Raised on unauthorized cross-workflow or cross-namespace memory access."""


class ProvenanceViolationError(ExecutionBoundaryError):
    """Raised on missing, forged, inconsistent, or silently promoted provenance."""


def generate_memory_hmac_key(length: int = 32) -> bytes:
    """Generate a cryptographically strong HMAC signing key for memory persistence."""
    if length < 16:
        raise ValueError("Memory HMAC key length must be at least 16 bytes")
    return os.urandom(length)


def join_taint(*levels: TaintLevel) -> TaintLevel:
    """Return the lattice join (least upper bound = maximum taint).

    Fails closed to ``TaintLevel.UNTRUSTED`` when called with no inputs.
    """
    if not levels:
        return TaintLevel.UNTRUSTED
    return TaintLevel(max(int(lv) for lv in levels))


def taint_from_source(source: ProvenanceSource, *, explicitly_tainted: bool = False) -> TaintLevel:
    """Assign initial taint level conservatively based on source classification."""
    if explicitly_tainted:
        return TaintLevel.UNTRUSTED
    if source in UNTRUSTED_SOURCES or source == ProvenanceSource.UNKNOWN:
        return TaintLevel.UNTRUSTED
    if source in (
        ProvenanceSource.AGENT_GENERATED,
        ProvenanceSource.AGENT_DELEGATION,
        ProvenanceSource.SUB_AGENT,
    ):
        return TaintLevel.DERIVED_UNTRUSTED
    return TaintLevel.TRUSTED


def taint_from_trust_level(trust_level: TrustLevel, *, tainted: bool = False) -> TaintLevel:
    """Map an AEGIS ``TrustLevel`` onto the M4.2 taint lattice."""
    if tainted or trust_level == TrustLevel.UNTRUSTED:
        return TaintLevel.UNTRUSTED
    if trust_level == TrustLevel.SEMI_TRUSTED:
        return TaintLevel.DERIVED_UNTRUSTED
    return TaintLevel.TRUSTED


def to_trust_level(taint: TaintLevel) -> TrustLevel:
    """Map an M4.2 ``TaintLevel`` back to AEGIS ``TrustLevel``."""
    if taint == TaintLevel.TRUSTED:
        return TrustLevel.TRUSTED
    if taint == TaintLevel.DERIVED_UNTRUSTED:
        return TrustLevel.SEMI_TRUSTED
    return TrustLevel.UNTRUSTED


def detect_untainted_promotion(
    claimed_taint: TaintLevel,
    parent_taints: Sequence[TaintLevel],
    *,
    sanitization_grant_id: str | None = None,
    allowed_sanitization_grants: frozenset[str] | None = None,
) -> bool:
    """Return True if ``claimed_taint`` improperly promotes tainted ancestry to TRUSTED.

    Promotion is permitted only when ``sanitization_grant_id`` is non-empty AND
    explicitly present in ``allowed_sanitization_grants``.
    """
    if claimed_taint != TaintLevel.TRUSTED:
        return False
    if not any(lv >= TaintLevel.DERIVED_UNTRUSTED for lv in parent_taints):
        return False
    return not (
        sanitization_grant_id
        and allowed_sanitization_grants is not None
        and sanitization_grant_id in allowed_sanitization_grants
    )
