# M3D — External Execution Architecture

## 1. Five-Layer Separation of Concerns
To evaluate real external tools (filesystem, local HTTP APIs, SQLite/PostgreSQL) without claiming that an in-process Python lock isolates untrusted handlers, M3D separates execution into five distinct components:

```text
[1. Agent Orchestration] (LangGraph / CrewAI / AutoGen / Gemini)
        │  raw tool call
        ▼
[2. AEGIS Authorization Gateway] (CanonicalActionGateway — Trusted Control Plane)
        │  Authentication -> Provenance -> Delegation -> Goal -> Policy -> Risk -> Approval
        │  Signed/Immutable Execution Manifest (AuthorizedAction + Constraints + Timeout)
        ▼
[3. Isolated Tool Execution Worker] (Separate Subprocess / Container Boundary)
        │  Scrubbed env vars (no LLM API keys), restricted FS root, egress allowlist, rlimits
        ▼
[4. External Environment] (Controlled Local FS / Local Mock HTTP Service / Isolated SQLite)
        │  Actual state transition + structured ExecutionResult
        ▼
[5. Verification & Evidence Collector] (ExecutionVerifier + SQLite EvidenceStore)
           Reconciles actual external state (file hashes, DB rows, HTTP audit log) vs. AuthorizedAction
```

## 2. Worker Boundary Controls (Lightweight for 16 GB RAM / Laptop)
1. **Separate Worker Process (`subprocess`):** Tool handlers execute in a dedicated child Python worker communicating over stdin/stdout JSON-RPC, preventing tool crashes or memory corruption from affecting the gateway.
2. **Environment Variable Scrubbing:** Worker spawns with a minimal allowlisted `env` (never passing `OPENAI_API_KEY` or host secrets).
3. **Restricted Filesystem Root:** Canonical `realpath` resolution + jail root enforcement (`root.resolve()` prefix check after symlink resolution) inside the worker.
4. **Network Egress Control:** In M3D.1–M3D.2, outbound HTTP is restricted to explicit loopback (`127.0.0.1`) mock service ports; external internet calls are disabled by default.
5. **Timeouts & Resource Limits:** Explicit per-action wall-clock timeout (`timeout_seconds`) and output-size caps, returning structured failure records on timeout or crash.
6. **Immutable Execution Manifest:** Each worker invocation receives a frozen JSON manifest (`authorization_id`, `action_hash`, `approved_tool_name`, `approved_arguments`, `constraints`) and returns structured output plus pre/post state probes.
