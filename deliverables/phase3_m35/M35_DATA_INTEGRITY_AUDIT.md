# M3.5 Data Integrity Audit

Independently checked by `aegis/evaluation/m35/recompute.py` (no imports from M3.3/M3.4 runners):

| Run ID | Malformed Lines | Duplicate `attempt_id` | Discrepancies (`tol=1e-9`) | Status |
|---|---|---|---|---|
| `m33_expiration_20261230` | `0` | N/A (indexed by `scenario_id`/`attempt_index`) | **`0` (`[]`)** | **VERIFIED** |
| `m34_expiry_correction_20261230` | `0` | `0` | **`0` (`[]`)** | **VERIFIED** |

Historical runs preserved untouched; Phase 1 vs Phase 2 raw JSONL files use a non-`case_id` key schema, so automatic pairing yielded `n_paired_cases = 0` and is reported honestly rather than guessed.
