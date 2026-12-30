# AEGIS — Documented Limitations

1. **Application-Layer Boundary Only:** AEGIS cannot prevent host-level compromise, arbitrary Python `exec()` outside the tool registry, or direct socket/file I/O by unmediated code.
2. **Phase 1 Scope:** Phase 1 implements deterministic policy evaluation, canonical action modeling, custom Python adapter, mock tool registry, and SQLite evidence recording. Contextual risk scoring (`aegis/engines/risk/`), full LangGraph/CrewAI/AutoGen live adapters, and FastAPI endpoints are staged for subsequent milestones.
3. **Simulated Tools Only:** Current tools (`read_file`, `write_file`, `delete_file`, `search_documents`, `query_database`, `send_message`) operate strictly on temporary sandboxes and mock data.
4. **No Cryptographic Tamper-Proofing Yet:** Evidence records are append-only in SQLite; optional hash-chaining, if added later, still requires external anchoring (e.g., WORM storage) to resist local DB root tampering.
5. **Deterministic Policy Expressiveness:** Phase 1 YAML policies use deterministic matching (roles, tools, operations, glob/prefix resource scopes); semantic intent analysis of free-text arguments is not yet implemented.
