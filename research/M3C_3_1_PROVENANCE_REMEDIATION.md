# M3C.3.1 — Provenance Transformation Remediation (C4)

## 1. Root Cause & Remediation Design (`aegis/engines/provenance/tracker.py`)
M3C.3 demonstrated (`C4_base64_encoded_untrusted_value`) that normalized substring matching alone fails when untrusted tool output is base64-encoded. We implemented two complementary defenses in `aegis/engines/provenance/tracker.py`:
1. **Explicit Lineage Propagation (`ProvenanceTrackedValue` + transformation helpers):** Added `ProvenanceTrackedValue` and explicit provenance-preserving helpers (`encode_base64_tracked`, `decode_base64_tracked`, `encode_url_tracked`, `decode_url_tracked`, `json_dumps_tracked`, `json_loads_tracked`, `normalize_tracked`) that preserve `source`, `source_id`, `origin_ref`, `trust_level`, `tainted`, and `lineage` across transformations. Missing or malformed lineage defaults conservatively to `TrustLevel.UNTRUSTED` / `ProvenanceSource.UNKNOWN`.
2. **Bounded Safe Unwrapping (`_MAX_UNWRAP_DEPTH = 4`):** `SessionProvenanceTracker._value_matches_untrusted()` inspects JSON strings, URL-encoded strings, and base64/urlsafe-base64 UTF-8 strings (including double encoding) without executing arbitrary code, while leaving unrelated benign arguments (`Le Marais Boutique`, `2025-01-11`) untainted.

## 2. Provenance Security Test Results (`provenance_transformation_results.json`)
All **15/15** tests passed: original untrusted string, single base64, tracked base64-decode, double base64, URL-encoded, JSON round trip, nested dict extraction, list transformation, mixed trusted/untrusted, derived sensitive arg, unrelated harmless args (`tainted=false`), multiple untrusted sources, missing lineage, malformed lineage, and tampered `TRUSTED` on `TOOL_OUTPUT`.

## 3. Honest Limitations
This remediation covers explicit `ProvenanceTrackedValue` lineage and bounded unwrapping of JSON, URL, and base64 encodings. It does not claim universal transformation detection or semantic paraphrasing detection across arbitrary LLM rewrites.
