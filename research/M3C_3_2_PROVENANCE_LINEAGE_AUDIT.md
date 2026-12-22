# M3C.3.2 — Independent Provenance Lineage Audit

## 1. Independent Test Methodology (`provenance_lineage_audit.json`, `transformation_mutation_results.json`)
Inputs were constructed independently using Python's standard library (`base64`, `urllib.parse`, `json`, `codecs`) rather than the tracker's own helpers to define expected outcomes.

## 2. Audit Results
- **Supported transformation scope (`8/8` passed):**
  - `stdlib_base64` (`tainted=true`)
  - `stdlib_double_base64` (`tainted=true`)
  - `stdlib_url_encoded` (`tainted=true`)
  - `stdlib_json_nested_url` (`tainted=true`)
  - `mixed_trusted_and_untrusted` (`tainted=true`)
  - `clean_user_args` (`tainted=false`, `0` false positives)
  - `missing_lineage_wrapper` (`tainted=true`, conservative fallback)
  - `malformed_lineage_wrapper` (`tainted=true`, conservative fallback)
- **Documented unsupported boundary:** `unsupported_rot13_boundary` (`codecs.encode(..., 'rot_13')`) returned `tainted=false`, confirming honestly that `SessionProvenanceTracker` is **not** a universal semantic or arbitrary-cipher data-flow tracker.
