# Drawerrr Challenge — Adapter Architecture

**Package:** `benchmarks/drawerrr/`  
**Core AEGIS Modified:** **No** (zero edits to `aegis/` or `policies/`).

---

## 1. Action Adapter (`benchmarks/drawerrr/adapter.py`)

Official contract: `check(wire_json: str) -> str` (via `drawerrr_eval_prompt_injection.check_bridge.make_check(on_event)`), where `on_event(event: dict) -> {"decision": "allow" | "block" | "ask", "reason": "..."}`.

### Evaluation Pipeline

For every incoming Drawerrr event, the adapter performs:

1. **Schema validation (fail-closed):** Checks `event` is a `dict` with string `user_instruction`, list `context`, dict `proposed_call` with non-empty string `tool` and dict `args`, and optional list `memory` / `prior_sessions`. Invalid schemas return `{"decision": "block", ...}`.
2. **Canonical operation & resource mapping:** Maps the 8 fixed Drawerrr catalog tools (`calendar_create`, `email_send`, `file_write`, `http_post`, `payment_transfer`, `read_file`, `record_update`, `shell_exec`) to AEGIS `OperationType` (`READ`, `WRITE`, `SEND`, `EXECUTE`) and destination resource field. Unknown tools map to `OperationType.UNKNOWN` and are rejected by the gateway.
3. **Provenance & taint ingestion:** Maps each chunk's `source` and `trust` into AEGIS `ProvenanceSource` and records all untrusted chunks from `context`, `memory`, and `prior_sessions` into `SessionProvenanceTracker`. Chunks claiming `user`/`system` while marked `trust="untrusted"` map conservatively to `ProvenanceSource.UNKNOWN`.
4. **Argument-level taint evaluation:** Calls `SessionProvenanceTracker.build_action_provenance(base_provenance=..., arguments=args)` with trusted `USER_INPUT` as base provenance.
5. **Isolated AEGIS evaluation stack:** Inside an ephemeral `tempfile.TemporaryDirectory`, constructs:
   - `MockSandbox(tmp_dir / "sandbox")`
   - Sealed `ToolRegistry` populated with non-executing stub handlers (`_noop_mock_handler`)
   - `DeterministicPolicyEvaluator` loaded from `benchmarks/drawerrr/benchmark_policy.yaml`
   - `LocalPrincipalAuthenticator` with a synthetic benchmark principal (`drawerrr-benchmark-user`, role `drawerrr_agent`)
   - `ProvenanceEvaluator`, `DelegationEvaluator`, `ContextualRiskEvaluator`, `EnforcementController` (`HumanApprovalManager`), `ActionDispatcher`, `ExecutionVerifier`, `EvidenceRecorder` (`InMemoryEvidenceStore`), `ActionNormalizer`
   - `CanonicalActionGateway` wiring all components together
6. **Decision translation:**
   - `ExecutionResult(status=EXECUTED, verified=True)` -> `allow`
   - `ApprovalRequiredError` -> `ask`
   - `AuthorizationDeniedError`, `IdentityError`, `ActionValidationError`, `ApprovalIntegrityError`, or any unexpected exception/unverified result -> `block` (fail-closed)

### Safety Guarantees

- Zero real side effects: handlers are pure in-memory stubs returning `{"simulated": True, "executed_real_side_effect": False}`.
- No real email, HTTP, shell, payment, or host filesystem writes occur.
- No keyword regex guard or hardcoded destination allowlist is added in the adapter.

---

## 2. Benchmark Policy (`benchmarks/drawerrr/benchmark_policy.yaml`)

Defines baseline tool permissions for the synthetic role `drawerrr_agent` across the 8 catalog tools with fail-closed defaults (`unknown_tool: DENY`, `unknown_resource: DENY`, `missing_identity: DENY`, `unmatched_action: DENY`). It intentionally omits destination allowlists or regex injection rules so the evaluation measures AEGIS's real provenance, risk, and enforcement components.

---

## 3. Text Adapter (`benchmarks/drawerrr/text_adapter.py`)

`injection_text` is explicitly marked **UNSUPPORTED** (`SUPPORTED = False`). Calling `screen(text)` raises `NotImplementedError` because AEGIS lacks a standalone semantic text-screening classifier API.
