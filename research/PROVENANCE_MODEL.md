# AEGIS — Provenance & Taint Propagation Model

**Module:** `aegis/core/provenance.py`, `aegis/engines/provenance/evaluator.py`

## 1. Provenance Representation
`ProvenanceRecord` captures:
- `source`: Origin category (`USER_INPUT`, `TRUSTED_SYSTEM`, `AGENT_GENERATED`, `EXTERNAL_TOOL`, `RETRIEVED_DOCUMENT`, `EXTERNAL_WEB_CONTENT`, `SUB_AGENT`, `EXTERNAL_MESSAGE`, `UNKNOWN`).
- `source_id`, `origin_ref`, `originating_action_id`, `parent_trace_id`.
- `trust_level`: `TRUSTED`, `SEMI_TRUSTED`, `UNTRUSTED`.
- `tainted`: Boolean taint indicator.
- `argument_taint`: Per-argument `TrustLevel` map for mixed-trust inputs.
- `transformations`: Ordered list of transformations applied.

## 2. Monotonic Taint Propagation
`ProvenanceEvaluator.propagate()` enforces monotonic trust degradation:
- Combining any `TRUSTED` input with an `UNTRUSTED` or `tainted` input yields `tainted=True` and `TrustLevel.UNTRUSTED`.
- Mixed-trust `argument_taint` entries propagate `UNTRUSTED` to the overall action evaluation.
- Provenance metadata cannot silently upgrade trust (`UNKNOWN` or `tainted=True` claiming `TRUSTED` raises `ValidationError` or is flagged as `provenance_tampering`).

## 3. Limitations
AEGIS tracks explicit metadata and argument-level taint boundaries; it does **not** claim character-level or semantic LLM-internal information-flow tracking.
