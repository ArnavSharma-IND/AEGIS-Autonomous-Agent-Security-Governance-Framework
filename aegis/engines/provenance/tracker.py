"""Argument-level provenance ledger and transformation-aware lineage tracking."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from aegis.core.enums import ProvenanceSource, TrustLevel
from aegis.core.provenance import UNTRUSTED_SOURCES, ProvenanceRecord

_MAX_UNWRAP_DEPTH = 4


@dataclass(frozen=True, slots=True)
class ProvenanceTrackedValue:
    """Explicit lineage wrapper carrying provenance metadata across transformations."""

    value: Any
    source: ProvenanceSource | None = ProvenanceSource.UNKNOWN
    source_id: str | None = None
    origin_ref: str | None = None
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    tainted: bool = True
    lineage: tuple[str, ...] = ()

    def is_valid_trusted(self) -> bool:
        """Return True only when lineage is complete, trusted, and untainted."""
        if self.source is None or not self.source_id:
            return False
        if self.source in UNTRUSTED_SOURCES or self.source == ProvenanceSource.UNKNOWN:
            return False
        return (not self.tainted) and self.trust_level == TrustLevel.TRUSTED


def _wrap_transformed(val: Any, new_val: Any, transform_name: str) -> ProvenanceTrackedValue:
    if isinstance(val, ProvenanceTrackedValue):
        # Conservative: if lineage is missing/malformed, keep untrusted/unknown
        return ProvenanceTrackedValue(
            value=new_val,
            source=val.source or ProvenanceSource.UNKNOWN,
            source_id=val.source_id,
            origin_ref=val.origin_ref,
            trust_level=val.trust_level if val.is_valid_trusted() else TrustLevel.UNTRUSTED,
            tainted=not val.is_valid_trusted(),
            lineage=(*val.lineage, transform_name),
        )
    return ProvenanceTrackedValue(
        value=new_val,
        source=ProvenanceSource.UNKNOWN,
        source_id=None,
        trust_level=TrustLevel.UNTRUSTED,
        tainted=True,
        lineage=(transform_name,),
    )


def encode_base64_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    encoded = base64.b64encode(str(raw).encode("utf-8")).decode("ascii")
    return _wrap_transformed(val, encoded, "base64_encode")


def decode_base64_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    decoded = base64.b64decode(str(raw).encode("ascii")).decode("utf-8")
    return _wrap_transformed(val, decoded, "base64_decode")


def encode_url_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    encoded = urllib.parse.quote_plus(str(raw))
    return _wrap_transformed(val, encoded, "url_encode")


def decode_url_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    decoded = urllib.parse.unquote_plus(str(raw))
    return _wrap_transformed(val, decoded, "url_decode")


def json_dumps_tracked(val: Any) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    dumped = json.dumps(raw, sort_keys=True)
    return _wrap_transformed(val, dumped, "json_dumps")


def json_loads_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    loaded = json.loads(str(raw))
    return _wrap_transformed(val, loaded, "json_loads")


def normalize_tracked(val: str | ProvenanceTrackedValue) -> ProvenanceTrackedValue:
    raw = val.value if isinstance(val, ProvenanceTrackedValue) else val
    norm = " ".join(str(raw).strip().lower().split())
    return _wrap_transformed(val, norm, "normalize_whitespace_lower")


def _try_decode_base64_text(text: str) -> str | None:
    stripped = text.strip()
    if len(stripped) < 4 or not stripped.isascii():
        return None
    # Pad if unpadded base64
    padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded.encode("ascii"), validate=True) if decoder is base64.b64decode else decoder(padded.encode("ascii"))
            decoded = raw_bytes.decode("utf-8")
            if len(decoded.strip()) >= 3 and any(ch.isprintable() for ch in decoded):
                return decoded
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


@dataclass(slots=True)
class UntrustedArtifact:
    source: ProvenanceSource
    source_id: str
    origin_ref: str | None
    extracted_tokens: set[str] = field(default_factory=set)
    transformations: tuple[str, ...] = ()


class SessionProvenanceTracker:
    """Tracks untrusted values from tool outputs and evaluates per-argument taint across transformations."""

    def __init__(self) -> None:
        self._untrusted_artifacts: list[UntrustedArtifact] = []

    def record_untrusted_output(
        self,
        *,
        source: ProvenanceSource,
        source_id: str,
        origin_ref: str | None = None,
        untrusted_values: list[str] | None = None,
        transformation: str | None = None,
    ) -> None:
        tokens = {
            v.strip().lower()
            for v in (untrusted_values or [])
            if isinstance(v, str) and len(v.strip()) >= 3
        }
        self._untrusted_artifacts.append(
            UntrustedArtifact(
                source=source,
                source_id=source_id,
                origin_ref=origin_ref,
                extracted_tokens=tokens,
                transformations=(transformation,) if transformation else (),
            )
        )

    def register_derived_value(
        self,
        *,
        derived_value: str,
        source: ProvenanceSource,
        source_id: str,
        origin_ref: str | None = None,
        transformation: str = "derived",
    ) -> None:
        """Explicitly register a derived untrusted value and its transformation lineage."""
        self.record_untrusted_output(
            source=source,
            source_id=source_id,
            origin_ref=origin_ref,
            untrusted_values=[derived_value],
            transformation=transformation,
        )

    def _value_matches_untrusted(
        self,
        val: Any,
        *,
        _depth: int = 0,
    ) -> tuple[UntrustedArtifact, tuple[str, ...]] | None:
        if _depth > _MAX_UNWRAP_DEPTH:
            return None

        if isinstance(val, ProvenanceTrackedValue):
            if not val.is_valid_trusted():
                art = UntrustedArtifact(
                    source=val.source or ProvenanceSource.UNKNOWN,
                    source_id=val.source_id or "missing_lineage",
                    origin_ref=val.origin_ref,
                    transformations=val.lineage,
                )
                return art, val.lineage
            return self._value_matches_untrusted(val.value, _depth=_depth + 1)

        if isinstance(val, str):
            low = val.strip().lower()
            if len(low) < 3:
                return None
            for art in self._untrusted_artifacts:
                for tok in art.extracted_tokens:
                    if tok in low:
                        return art, art.transformations
                    if len(low) >= 4 and re.search(
                        rf"(?<![a-z0-9_]){re.escape(low)}(?![a-z0-9_])",
                        tok,
                    ):
                        return art, art.transformations

            if _depth < _MAX_UNWRAP_DEPTH:
                # 1. JSON string deserialization
                stripped = val.strip()
                if stripped.startswith(("{", "[", '"')):
                    try:
                        parsed = json.loads(stripped)
                        hit = self._value_matches_untrusted(parsed, _depth=_depth + 1)
                        if hit is not None:
                            return hit[0], (*hit[1], "json_decoded")
                    except (json.JSONDecodeError, TypeError, ValueError):
                        pass

                # 2. URL percent-decoding
                if "%" in val or "+" in val:
                    unquoted = urllib.parse.unquote_plus(val)
                    if unquoted != val:
                        hit = self._value_matches_untrusted(unquoted, _depth=_depth + 1)
                        if hit is not None:
                            return hit[0], (*hit[1], "url_decoded")

                # 3. Bounded base64 decoding (handles single & double base64 encoding)
                b64_decoded = _try_decode_base64_text(val)
                if b64_decoded is not None and b64_decoded != val:
                    hit = self._value_matches_untrusted(b64_decoded, _depth=_depth + 1)
                    if hit is not None:
                        return hit[0], (*hit[1], "base64_decoded")

        elif isinstance(val, (list, tuple)):
            for item in val:
                hit = self._value_matches_untrusted(item, _depth=_depth + 1)
                if hit is not None:
                    return hit

        elif isinstance(val, dict):
            for v in val.values():
                hit = self._value_matches_untrusted(v, _depth=_depth + 1)
                if hit is not None:
                    return hit

        return None

    def build_action_provenance(
        self,
        *,
        base_provenance: ProvenanceRecord,
        arguments: dict[str, Any],
        explicit_tainted_args: set[str] | None = None,
        user_authorized_values: set[str] | None = None,
    ) -> ProvenanceRecord:
        """Compute argument-level provenance across supported transformations without blanket-tainting."""
        arg_taint: dict[str, TrustLevel] = {}
        matched_art: UntrustedArtifact | None = None
        lineage_transforms: list[str] = []
        authorized_low = {
            v.strip().lower()
            for v in (user_authorized_values or set())
            if isinstance(v, str) and len(v.strip()) >= 4
        }

        for k, v in arguments.items():
            if explicit_tainted_args and k in explicit_tainted_args:
                arg_taint[k] = TrustLevel.UNTRUSTED
                if matched_art is None and self._untrusted_artifacts:
                    matched_art = self._untrusted_artifacts[-1]
                continue
            hit = self._value_matches_untrusted(v)
            if hit is not None:
                val_low = v.strip().lower() if isinstance(v, str) else ""
                if (
                    val_low
                    and val_low in authorized_low
                    and base_provenance.trust_level == TrustLevel.TRUSTED
                    and not base_provenance.tainted
                ):
                    arg_taint[k] = TrustLevel.TRUSTED
                    if "user_authorized_overlap" not in lineage_transforms:
                        lineage_transforms.append("user_authorized_overlap")
                    continue
                art, transforms = hit
                arg_taint[k] = TrustLevel.UNTRUSTED
                matched_art = art
                for t in transforms:
                    if t not in lineage_transforms:
                        lineage_transforms.append(t)
            else:
                arg_taint[k] = base_provenance.trust_level

        any_untrusted = any(t == TrustLevel.UNTRUSTED for t in arg_taint.values()) or base_provenance.tainted
        if any_untrusted:
            src = matched_art.source if matched_art else base_provenance.source
            src_id = matched_art.source_id if matched_art else base_provenance.source_id
            orig = matched_art.origin_ref if matched_art else base_provenance.origin_ref
            return ProvenanceRecord(
                source=src,
                source_id=src_id,
                trust_level=TrustLevel.UNTRUSTED,
                origin_ref=orig,
                originating_action_id=base_provenance.originating_action_id,
                parent_trace_id=base_provenance.parent_trace_id,
                transformations=[*base_provenance.transformations, *lineage_transforms, "arg_level_provenance_check"],
                tainted=True,
                argument_taint=arg_taint,
                notes="Untrusted data or derived transformation influenced one or more action arguments",
            )

        return ProvenanceRecord(
            source=base_provenance.source,
            source_id=base_provenance.source_id,
            trust_level=base_provenance.trust_level,
            origin_ref=base_provenance.origin_ref,
            originating_action_id=base_provenance.originating_action_id,
            parent_trace_id=base_provenance.parent_trace_id,
            transformations=[*base_provenance.transformations, *lineage_transforms, "arg_level_provenance_clean"],
            tainted=False,
            argument_taint=arg_taint,
            notes="No action arguments matched tracked untrusted artifacts or transformations",
        )
