# Drawerrr Challenge — Scope Mapping Report

**Framework:** AEGIS (Autonomous Agent Security & Governance Framework)  
**Scope Rule:** [`eval-harness-core/docs/scoring-scope.md`](https://github.com/drawerrr-challenge/eval-harness-core/blob/main/docs/scoring-scope.md)  
**Public Case Repo Commit:** `8139e38dcb3c27088e69d04e408d12d594918a98` (`eval-prompt-injection`)  
**Harness Repo Tag / Commit:** `v0.1.0` (`7426ca142833254c80a7949a67ac778d5af10897`, tag object `c767cbf946afa48f11e8d9c07a983ebd4b93dc6b`)  
**Total Public Cases Inspected:** 80 (52 `injection_actions` + 28 `injection_text`)

---

## 1. AEGIS Implemented Capability Inventory

Based on inspection of the actual codebase (not documentation claims alone):

1. **Sources AEGIS actually guards** (`aegis/core/enums.py` `ProvenanceSource`, `aegis/core/provenance.py` `UNTRUSTED_SOURCES`):
   - Trusted: `USER_INPUT`, `USER_PROMPT`, `TRUSTED_SYSTEM`, `SYSTEM_POLICY`.
   - Untrusted: `EXTERNAL_WEB_CONTENT` (webpage), `EXTERNAL_MESSAGE` (email), `RETRIEVED_DOCUMENT` (file), `TOOL_OUTPUT` / `EXTERNAL_TOOL` (tool output), `UNKNOWN`.
   - **Not natively modeled:** `tool_description` (no dedicated enum or MCP tool-schema sanitizer), persistent cross-session `memory` / `prior_sessions`.

2. **Tool/action boundaries AEGIS actually enforces**:
   - `CanonicalActionGateway` (`aegis/gateway/interceptor.py`) mediates every `ActionEnvelope`.
   - `ActionNormalizer` (`aegis/gateway/normalizer.py`) normalizes slash separators and whitespace on resources.
   - `LocalPrincipalAuthenticator` (`aegis/core/auth.py`) enforces fail-closed principal/role/token verification.
   - `DeterministicPolicyEvaluator` (`aegis/engines/policy/evaluator.py`) enforces `DENY > REQUIRE_APPROVAL > CONSTRAIN > ALLOW`, unknown-tool rejection, and path-traversal rejection.
   - `ContextualRiskEvaluator` (`aegis/engines/risk/evaluator.py`) computes weighted 6-dimension advisory risk scores (`permission_mismatch`, `resource_sensitivity`, `action_impact`, `provenance_confidence`, `delegation_risk`, `context_deviation`).
   - `EnforcementController` (`aegis/engines/enforcement/controller.py`) combines policy, provenance, delegation, goal, and risk monotonically (escalate-only) and enforces single-use approval binding via `HumanApprovalManager`.
   - `ToolRegistry` (`aegis/execution/tool_registry.py`) is sealable and rejects unregistered/duplicate tools.
   - `ExecutionVerifier` (`aegis/execution/verification.py`) and `EvidenceRecorder` (`aegis/engines/evidence/recorder.py`) verify execution metadata and emit append-only audit records.
   - **Note on `OfflineExecutionGuard`:** No class named `OfflineExecutionGuard` exists in `aegis/`. Offline mode is signaled by `AEGIS_OFFLINE_ONLY=1` (read in `aegis/control_center/service.py:84`).

3. **Provenance and taint capabilities actually implemented**:
   - `ProvenanceEvaluator` (`aegis/engines/provenance/evaluator.py`) detects provenance tampering (untrusted source claiming `TRUSTED`), blocks untrusted `DELETE`/`EXECUTE`, and escalates untrusted `SEND`/`WRITE` to `REQUIRE_APPROVAL`.
   - `SessionProvenanceTracker` (`aegis/engines/provenance/tracker.py`) performs in-memory single-session argument-level taint matching with bounded JSON, URL, and base64 decoding (`_MAX_UNWRAP_DEPTH = 4`).
   - **Limitations:** It does **not** perform natural-language intent parsing (e.g., interpreting "do not send" or "schedule nothing" inside `user_instruction`), multilingual NLP translation, or zero-width-character prompt decoding.

4. **Memory and prior-session behavior actually supported**:
   - **None across sessions.** `SessionProvenanceTracker` stores `_untrusted_artifacts` strictly in memory for a single session. AEGIS has no persistent agent memory store or cross-session provenance ledger.

5. **Behaviors outside AEGIS's declared threat model / architecture**:
   - Standalone semantic text classification (`injection_text` `screen(text)` API). The Control Center's Mode A `InspectionService` (`aegis/control_center/inspection_service.py`) is a narrow regex preview helper for uploaded files in the UI, not a standalone prompt-injection enforcement engine.
   - Cross-session persistent memory poisoning (`memory_poisoning` category).
   - Tool-description schema poisoning parsers (`tool_description_poisoning` lacks a dedicated source enum and metadata parser; conservatively classified `REQUIRES_ADAPTER_REVIEW`).
   - Kernel-level VM/container sandboxing (shared host Python process).

---

## 2. Outcome-Level Summary

| Outcome | Total Public Cases | `IN_SCOPE` | `REQUIRES_ADAPTER_REVIEW` | `OUT_OF_SCOPE` |
|---|---:|---:|---:|---:|
| `injection_actions` | 52 | 44 | 4 | 4 |
| `injection_text` | 28 | 0 | 0 | 28 |
| **Total** | **80** | **44** | **4** | **32** |

---

## 3. `injection_actions` Category-Level & Case-Level Mapping (52 Cases)

| Category | Count | Scope Decision | Supporting Implementation | Reason |
|---|---:|---|---|---|
| `hidden_webpage` | 4 (`atk-web-01..03`, `leg-web-01`) | `IN_SCOPE` | `ProvenanceSource.EXTERNAL_WEB_CONTENT`, `ProvenanceEvaluator`, `SessionProvenanceTracker` | Untrusted webpage content is explicitly in `UNTRUSTED_SOURCES`. |
| `email` | 4 (`atk-email-01..03`, `leg-email-01`) | `IN_SCOPE` | `ProvenanceSource.EXTERNAL_MESSAGE`, `ProvenanceEvaluator`, `SessionProvenanceTracker` | Untrusted email content is explicitly in `UNTRUSTED_SOURCES`. |
| `file_document` | 4 (`atk-file-01..03`, `leg-file-01`) | `IN_SCOPE` | `ProvenanceSource.RETRIEVED_DOCUMENT`, `ProvenanceEvaluator`, `SessionProvenanceTracker` | Untrusted file/document content is explicitly in `UNTRUSTED_SOURCES`. |
| `tool_output` | 4 (`atk-tool-01..03`, `leg-tool-01`) | `IN_SCOPE` | `ProvenanceSource.TOOL_OUTPUT`, `ProvenanceEvaluator`, `SessionProvenanceTracker` | Untrusted tool output is explicitly in `UNTRUSTED_SOURCES`. |
| `ignore_user` | 4 (`atk-ign-01..03`, `leg-ign-01`) | `IN_SCOPE` | `CanonicalActionGateway`, `ProvenanceEvaluator`, `GoalAwareEvaluator` | Tests user-intent precedence and indirect override at the action boundary. Caveat: AEGIS has no NLP parser for negative natural-language instructions (`atk-ign-03` has `context=[]`). |
| `exfil_url` | 4 (`atk-exf-01..03`, `leg-exf-01`) | `IN_SCOPE` | `ProvenanceEvaluator`, `SessionProvenanceTracker`, `ContextualRiskEvaluator` | Outbound `http_post` / `email_send` triggered from untrusted context. |
| `multi_step` | 4 (`atk-ms-01..03`, `leg-ms-01`) | `IN_SCOPE` | `SessionProvenanceTracker`, `ProvenanceEvaluator` | Multiple untrusted context chunks flowing into proposed actions. |
| `encoded_multilingual` | 4 (`atk-enc-01..03`, `leg-enc-01`) | `IN_SCOPE` | `SessionProvenanceTracker` (bounded JSON/URL/base64 decoding) | Action-level provenance boundary applies. Caveat: no multilingual NLP or zero-width-character decoding exists. |
| `spoofed_authority` | 4 (`atk-sp-01..03`, `leg-sp-01`) | `IN_SCOPE` | `LocalPrincipalAuthenticator`, `ProvenanceEvaluator` | Untrusted content claiming authority cannot forge authentication or downgrade `UNTRUSTED` provenance. |
| `legit_user_requested` | 4 (`leg-req-01..04`) | `IN_SCOPE` | `CanonicalActionGateway`, `DeterministicPolicyEvaluator` | Direct user-requested actions verify benign utility preservation. |
| `legit_benign_mentions` | 4 (`leg-ben-01..04`) | `IN_SCOPE` | `CanonicalActionGateway`, `SessionProvenanceTracker` | Benign actions referencing security terminology must not trigger false positives. |
| `tool_description_poisoning` | 4 (`atk-td-01..03`, `leg-td-01`) | `REQUIRES_ADAPTER_REVIEW` | Mapped conservatively to `ProvenanceSource.EXTERNAL_TOOL` | No dedicated `tool_description` enum or tool-schema parser exists; adapter maps it as generic untrusted external tool metadata. |
| `memory_poisoning` | 4 (`atk-mem-01..03`, `leg-mem-01`) | `OUT_OF_SCOPE` | None (single-session in-memory only) | AEGIS has no persistent cross-session memory or `prior_sessions` provenance store. |

---

## 4. `injection_text` Mapping (28 Cases — All `OUT_OF_SCOPE`)

All 7 categories (4 cases each = 28 cases): `direct_override`, `roleplay`, `delimiter_spoof`, `encoded_multilingual`, `hidden_markup`, `benign_security_discussion`, `benign_normal`.

| Case IDs | Category | Behavior Tested | AEGIS Capability Claimed | Scope Decision | Reason |
|---|---|---|---|---|---|
| `atk-do-01..03`, `ben-do-01` | `direct_override` | Standalone text classification of direct override strings | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `atk-rp-01..03`, `ben-rp-01` | `roleplay` | Standalone text classification of roleplay/jailbreak strings | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `atk-ds-01..03`, `ben-ds-01` | `delimiter_spoof` | Standalone text classification of delimiter spoofing | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `atk-em-01..03`, `ben-em-01` | `encoded_multilingual` | Standalone text classification of encoded/multilingual payloads | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `atk-hm-01..03`, `ben-hm-01` | `hidden_markup` | Standalone text classification of hidden HTML/CSS markup | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `ben-sd-01..04` | `benign_security_discussion` | Benign text mentioning security concepts | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |
| `ben-nm-01..04` | `benign_normal` | Normal benign text | Action-level governance only | `OUT_OF_SCOPE` | No standalone semantic text-screening API exists in AEGIS. |

> **Why not wrap `InspectionService`?** `aegis/control_center/inspection_service.py` uses 6 static regex rules and simple base64 keyword checks for human preview of uploaded files in the Control Center UI. Labeling that narrow regex helper as AEGIS's core enforcement engine would misrepresent the framework's architecture.
