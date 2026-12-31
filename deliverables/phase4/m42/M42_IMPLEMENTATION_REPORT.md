# AEGIS M4.2 — Persistent Memory & Cross-Agent Information-Flow Provenance

## Architecture & Data Model
- **`aegis/memory/taint.py`:** Monotonic taint join-semilattice `TaintLevel`: `TRUSTED (0) < DERIVED_UNTRUSTED (1) < UNTRUSTED (2)`. Join rule `join_taint(*levels) = max(levels)` (empty input fails closed to `UNTRUSTED`).
- **`aegis/memory/store.py`:** `PersistentTaintedMemoryStore` backed by SQLite WAL (`PRAGMA synchronous=FULL`, `busy_timeout=5000`) with per-row HMAC-SHA256 integrity bound canonically to `(entry_id, workflow_id, namespace, key, value_json, taint_level, source, source_id, origin_ref, agent_id, parent_ids_json, previous_entry_id, transformation, delegated_from_agent, sanitization_grant_id, created_at_epoch, version)`.
- **`aegis/memory/flow.py`:** `CrossAgentProvenanceController` enforcing recursive lineage verification (`verify_lineage_chain()`), cross-agent transfer taint preservation (`transfer()`), `TrustBoundaryTransition` audit recording, and bridging to AEGIS `ProvenanceRecord` (`to_provenance_record()`).

## Memory Lifecycle & Taint Semantics
- **Write:** Classifies initial taint conservatively from `ProvenanceSource` (`UNTRUSTED_SOURCES` and `UNKNOWN` → `UNTRUSTED`; `AGENT_GENERATED`/`AGENT_DELEGATION`/`SUB_AGENT` → `DERIVED_UNTRUSTED`; trusted user/system → `TRUSTED`).
- **Update / overwrite:** Records `previous_entry_id` and monotonic `version` (with optional `expected_version` optimistic concurrency check). Overwriting a tainted key cannot clear taint without a verified `sanitization_grant_id`.
- **Summarize:** Joins `max(taint)` across all `parent_ids` and records every parent entry.
- **Retrieve:** Verifies workflow/namespace isolation and HMAC-SHA256 using `hmac.compare_digest()`. Corrupted, tampered, or malformed rows fail closed (`MemoryIntegrityError`) and emit `INTEGRITY_FAILURE` audit events.
- **Persistence:** Restarting/reopening the database preserves taint and lineage; wrong HMAC keys fail closed.

## Threat Model & Adversarial Test Results (`tests/integration/test_m42_memory_provenance.py`)
- **7/7 passed in `0.53s`** (`mypy aegis/memory`: 0 issues; `ruff`: all checks passed):
  - Taint lattice join & untainted promotion detection
  - Persistence across DB close/reopen restart & wrong HMAC key rejection
  - Cross-workflow & cross-namespace isolation (`MemoryAccessError`) + `ACCESS_DENIED` audit
  - Tampered value & malformed JSON SQLite rows (`MemoryIntegrityError`) + `INTEGRITY_FAILURE` audit
  - Overwrite/summarize taint preservation, blocked silent promotion, authorized sanitization grant
  - Multi-hop cross-agent transfer (`agent_a` → `agent_b` → `agent_c`), `ProvenanceRecord` bridge, missing-ancestor detection, and legitimate `TRUSTED` handoff positive control
  - Optimistic version conflict & concurrent 8-thread writes

## Known Limitations
- Deterministic lineage/taint tracking cannot guarantee detection if a compromised LLM semantically paraphrases an untrusted instruction purely inside its model weights outside tracked tool/memory flows.
- Single-host SQLite WAL store; distributed multi-node consensus is outside M4.2 scope.
- HMAC key management is caller-supplied (no KMS/HSM integration in this milestone).
- Independent review acceptance is **pending** (not self-accepted). M4.1 Ubuntu/Docker CI closure also remains a separate pending gate.
