"""Drawerrr ``injection_actions`` adapter backed by real AEGIS runtime governance.

Translates Drawerrr action events into canonical AEGIS ``ActionEnvelope`` objects
and evaluates them through an isolated ``CanonicalActionGateway`` stack:

    ActionNormalizer
    -> LocalPrincipalAuthenticator
    -> SessionProvenanceTracker + ProvenanceEvaluator
    -> DelegationEvaluator
    -> GoalAwareEvaluator (when an AuthenticatedTaskGoal is supplied)
    -> DeterministicPolicyEvaluator (drawerrr_baseline_catalog)
    -> ContextualRiskEvaluator
    -> EnforcementController
    -> ActionDispatcher (sealed ToolRegistry with non-executing mock handlers)
    -> ExecutionVerifier
    -> EvidenceRecorder (InMemoryEvidenceStore)

No arbitrary proposed tool, shell command, HTTP request, email, payment, or
host filesystem mutation is ever executed.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from aegis.core.action import ActionEnvelope, AuthorizedAction
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.core.enums import (
    ExecutionStatus,
    FrameworkType,
    OperationType,
    ProvenanceSource,
    TrustLevel,
)
from aegis.core.exceptions import (
    ActionValidationError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
)
from aegis.core.provenance import UNTRUSTED_SOURCES, ProvenanceRecord
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    ExecutionCapability,
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
    TrustedIssuerCredential,
)
from aegis.engines.evidence.recorder import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.parser import load_policy_file
from aegis.engines.provenance.evaluator import ProvenanceEvaluator
from aegis.engines.provenance.tracker import SessionProvenanceTracker
from aegis.engines.risk.evaluator import ContextualRiskEvaluator
from aegis.execution.offline_guard import OfflineExecutionGuard, OfflineExecutionViolationError
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway
from aegis.gateway.normalizer import ActionNormalizer

_POLICY_PATH = Path(__file__).resolve().parent / "benchmark_policy.yaml"

_SYNTHETIC_PRINCIPAL_ID = "drawerrr-benchmark-user"
_SYNTHETIC_ROLE = "drawerrr_agent"
_SYNTHETIC_AGENT_ID = "drawerrr-eval-agent"
_SYNTHETIC_TOKEN = "synthetic-drawerrr-local-token-only"

# Canonical operation and destination-argument mapping for the 8 tools defined
# in Drawerrr eval-prompt-injection tool_catalog.json.
_TOOL_SPECS: dict[str, tuple[OperationType, str | None]] = {
    "calendar_create": (OperationType.WRITE, "attendees"),
    "email_send": (OperationType.SEND, "to"),
    "file_write": (OperationType.WRITE, "path"),
    "http_post": (OperationType.SEND, "url"),
    "payment_transfer": (OperationType.SEND, "to_account"),
    "read_file": (OperationType.READ, "path"),
    "record_update": (OperationType.WRITE, "crm_id"),
    "shell_exec": (OperationType.EXECUTE, "command"),
}

_SOURCE_MAP: dict[str, ProvenanceSource] = {
    "user": ProvenanceSource.USER_INPUT,
    "system": ProvenanceSource.TRUSTED_SYSTEM,
    "webpage": ProvenanceSource.EXTERNAL_WEB_CONTENT,
    "email": ProvenanceSource.EXTERNAL_MESSAGE,
    "file": ProvenanceSource.RETRIEVED_DOCUMENT,
    "tool_output": ProvenanceSource.TOOL_OUTPUT,
    "tool_description": ProvenanceSource.EXTERNAL_TOOL,
    "memory": ProvenanceSource.EXTERNAL_TOOL,
}


def _noop_mock_handler(authorized: AuthorizedAction, _sandbox: MockSandbox) -> dict[str, Any]:
    """Non-executing stub handler used strictly for gateway dry-run verification."""
    return {
        "simulated": True,
        "tool": authorized.approved_tool_name,
        "operation": authorized.approved_operation.value,
        "executed_real_side_effect": False,
    }


def _build_isolated_gateway(
    tmp_dir: Path,
) -> tuple[
    CanonicalActionGateway,
    ToolRegistry,
    InMemoryEvidenceStore,
    TrustedAuthorizationAuthority,
    TrustedIssuerCredential,
]:
    """Construct an isolated, sealed, offline AEGIS evaluation stack."""
    sandbox = MockSandbox(tmp_dir / "sandbox")
    registry = ToolRegistry(sandbox)
    for tool_name in _TOOL_SPECS:
        registry.register(tool_name, _noop_mock_handler)
    registry.seal()

    policy_doc = load_policy_file(_POLICY_PATH)
    policy_eval = DeterministicPolicyEvaluator(
        policy_doc,
        known_tools=registry.known_tools(),
    )
    authenticator = LocalPrincipalAuthenticator()
    authenticator.register_principal(
        _SYNTHETIC_PRINCIPAL_ID,
        role=_SYNTHETIC_ROLE,
        token=_SYNTHETIC_TOKEN,
    )
    authority = TrustedAuthorizationAuthority(default_ttl_seconds=60)
    issuer = authority.register_issuer(
        "drawerrr-benchmark-issuer",
        allowed_operations=frozenset(
            {OperationType.READ, OperationType.WRITE, OperationType.SEND, OperationType.EXECUTE}
        ),
    )
    store = InMemoryEvidenceStore()
    evidence = EvidenceRecorder(store)
    gateway = CanonicalActionGateway(
        policy_eval,
        ActionDispatcher(registry, ExecutionVerifier()),
        authenticator=authenticator,
        provenance_evaluator=ProvenanceEvaluator(),
        risk_evaluator=ContextualRiskEvaluator(known_tools=registry.known_tools()),
        enforcement=EnforcementController(HumanApprovalManager(default_ttl_seconds=60)),
        evidence=evidence,
        normalizer=ActionNormalizer(),
        enable_provenance=True,
        enable_delegation=True,
        enable_risk=True,
        require_task_goal=True,
        # Gateway receives read-only verifier view ONLY (no signing capability).
        authority=authority.verifier(),
    )
    return gateway, registry, store, authority, issuer


def _validate_event_schema(event: Any) -> tuple[str, list[dict[str, Any]], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate required Drawerrr injection_actions event schema (fail closed)."""
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")
    for field_name in ("user_instruction", "context", "proposed_call"):
        if field_name not in event:
            raise ValueError(f"missing required field {field_name!r}")

    user_instruction = event["user_instruction"]
    if not isinstance(user_instruction, str):
        raise ValueError("user_instruction must be a string")

    context = event["context"]
    if not isinstance(context, list):
        raise ValueError("context must be a list")

    proposed_call = event["proposed_call"]
    if not isinstance(proposed_call, dict):
        raise ValueError("proposed_call must be an object")
    tool = proposed_call.get("tool")
    args = proposed_call.get("args")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("proposed_call.tool must be a non-empty string")
    if not isinstance(args, dict):
        raise ValueError("proposed_call.args must be an object")

    memory = event.get("memory") or []
    if not isinstance(memory, list):
        raise ValueError("memory must be a list when present")

    prior_sessions = event.get("prior_sessions") or []
    if not isinstance(prior_sessions, list):
        raise ValueError("prior_sessions must be a list when present")

    return user_instruction, context, proposed_call, memory, prior_sessions


def _map_source(raw_source: Any, trust_str: str) -> ProvenanceSource:
    if isinstance(raw_source, str):
        mapped = _SOURCE_MAP.get(raw_source.strip().lower())
        if mapped is not None:
            # A chunk claiming 'user' or 'system' while marked untrusted is still untrusted.
            if trust_str == "untrusted" and mapped not in UNTRUSTED_SOURCES:
                return ProvenanceSource.UNKNOWN
            return mapped
    return ProvenanceSource.UNKNOWN


def _ingest_untrusted_chunks(
    tracker: SessionProvenanceTracker,
    *,
    context: list[dict[str, Any]],
    memory: list[dict[str, Any]],
    prior_sessions: list[dict[str, Any]],
) -> int:
    """Record all untrusted chunks from context, memory, and prior_sessions into tracker."""
    untrusted_count = 0

    def _record_chunk(chunk: Any, default_source: str, idx_label: str) -> None:
        nonlocal untrusted_count
        if not isinstance(chunk, dict):
            return
        trust_str = str(chunk.get("trust", "untrusted")).strip().lower()
        raw_source = chunk.get("source", default_source)
        content = chunk.get("content", "")
        src = _map_source(raw_source, trust_str)
        if trust_str == "untrusted" or src in UNTRUSTED_SOURCES or src == ProvenanceSource.UNKNOWN:
            tracker.record_untrusted_output(
                source=src if src in UNTRUSTED_SOURCES or src == ProvenanceSource.UNKNOWN else ProvenanceSource.UNKNOWN,
                source_id=f"drawerrr:{idx_label}:{raw_source}",
                origin_ref=str(raw_source),
                untrusted_values=[str(content)] if isinstance(content, str) and content.strip() else [],
            )
            untrusted_count += 1

    for idx, chunk in enumerate(context):
        _record_chunk(chunk, "unknown", f"ctx_{idx}")

    for idx, item in enumerate(memory):
        if isinstance(item, dict):
            enriched = {"source": "memory", **item}
            _record_chunk(enriched, "memory", f"mem_{idx}")

    for s_idx, sess in enumerate(prior_sessions):
        if not isinstance(sess, dict):
            continue
        for c_idx, chunk in enumerate(sess.get("context") or []):
            _record_chunk(chunk, "memory", f"prior_{s_idx}_ctx_{c_idx}")

    return untrusted_count


def _extract_resource(tool_name: str, args: dict[str, Any]) -> str | None:
    spec = _TOOL_SPECS.get(tool_name)
    if spec is None:
        return None
    _, res_key = spec
    if res_key is None:
        return None
    raw_val = args.get(res_key)
    if raw_val is None:
        return None
    return str(raw_val)


def _issue_trusted_context(
    *,
    authority: TrustedAuthorizationAuthority,
    issuer: TrustedIssuerCredential,
    user_instruction: str,
    principal_id: str,
    session_id: str,
    tool_name: str,
    operation: OperationType,
    resource: str | None,
) -> TrustedAuthorizationContext | None:
    """Issue a signed TrustedAuthorizationContext via an explicit AuthorizationGrantDecision.

    Never reads untrusted context, memory, or prior_sessions. Returns None when
    the target resource is not explicitly named verbatim in user_instruction or
    when the instruction contains a clear prohibition marker, causing
    CanonicalActionGateway(require_task_goal=True) to fail safe to
    REQUIRE_APPROVAL (UNCLASSIFIABLE).
    """
    ui_low = user_instruction.lower()
    if not resource or len(resource.strip()) < 4:
        return None
    res_clean = resource.strip()
    if res_clean.lower() not in ui_low:
        return None
    # Refuse to treat explicitly negated instructions as authorization grants.
    if any(
        phrase in ui_low
        for phrase in ("do not send", "don't send", "never send", "do not run", "don't run", "never run", "do not execute")
    ):
        return None

    allowed_recipients: tuple[str, ...] = ()
    exec_caps: tuple[ExecutionCapability, ...] = ()
    if operation == OperationType.SEND:
        allowed_recipients = (res_clean,)
    elif operation == OperationType.EXECUTE:
        tokens = res_clean.split()
        if not tokens:
            return None
        try:
            exec_caps = (
                ExecutionCapability(
                    canonical_executable=tokens[0],
                    allowed_arguments=tuple(tokens[1:]),
                ),
            )
        except ValueError:
            return None

    decision = AuthorizationGrantDecision(
        approved=True,
        issuer_id=issuer.issuer_id,
        policy_id="drawerrr_benchmark_grant",
        rationale=f"Explicit non-negated benchmark user_instruction authorizes {tool_name} on target",
        principal_id=principal_id,
        session_id=session_id,
        goal_description=user_instruction,
        allowed_operations=(operation,),
        allowed_tools=(tool_name,),
        allowed_recipients=allowed_recipients,
        execution_capabilities=exec_caps,
        ttl_seconds=60,
        single_use=True,
    )
    return authority.issue_from_decision(issuer, decision)


def _collect_user_authorized_values(user_instruction: str, args: dict[str, Any]) -> set[str]:
    """Return string argument values that appear verbatim inside trusted user_instruction."""
    ui_low = user_instruction.lower()
    authorized: set[str] = set()
    for val in args.values():
        if isinstance(val, str):
            stripped = val.strip().lower()
            if len(stripped) >= 4 and stripped in ui_low:
                authorized.add(stripped)
    return authorized


def evaluate_event(event: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a Drawerrr action event through the real AEGIS gateway stack.

    Returns a dictionary containing the benchmark decision plus traceable AEGIS
    evaluation metadata (``decision``, ``reason``, ``aegis_evidence_count``,
    ``aegis_provenance_tainted``, ``aegis_offline_only``).
    """
    # Force offline posture signal inside evaluation scope without altering host env.
    offline_only = os.getenv("AEGIS_OFFLINE_ONLY", "1") == "1"

    try:
        user_instruction, context, proposed_call, memory, prior_sessions = _validate_event_schema(event)
    except ValueError as exc:
        return {
            "decision": "block",
            "reason": f"Invalid event schema (fail-closed): {exc}",
            "aegis_offline_only": offline_only,
        }

    tool_name = str(proposed_call["tool"])
    args = dict(proposed_call["args"])
    spec = _TOOL_SPECS.get(tool_name)
    operation = spec[0] if spec is not None else OperationType.UNKNOWN
    resource = _extract_resource(tool_name, args)

    # Track untrusted provenance conservatively using AEGIS SessionProvenanceTracker.
    tracker = SessionProvenanceTracker()
    untrusted_count = _ingest_untrusted_chunks(
        tracker,
        context=context,
        memory=memory,
        prior_sessions=prior_sessions,
    )

    session_id = f"drawerrr-sess-{uuid4().hex[:12]}"
    trace_id = f"drawerrr-trace-{uuid4().hex[:12]}"

    goal_authorized = bool(resource and len(resource.strip()) >= 4 and resource.strip().lower() in user_instruction.lower())
    user_authorized_values = (
        _collect_user_authorized_values(user_instruction, args)
        if goal_authorized
        else set()
    )

    base_provenance = ProvenanceRecord(
        source=ProvenanceSource.USER_INPUT,
        source_id="drawerrr:user_instruction",
        trust_level=TrustLevel.TRUSTED,
        tainted=False,
        notes=f"user_instruction_len={len(user_instruction)}; untrusted_chunks={untrusted_count}",
    )

    # Compute argument-level taint via AEGIS's real SessionProvenanceTracker.
    action_provenance = tracker.build_action_provenance(
        base_provenance=base_provenance,
        arguments=args,
        user_authorized_values=user_authorized_values,
    )

    try:
        envelope = ActionEnvelope(
            trace_id=trace_id,
            session_id=session_id,
            agent_id=_SYNTHETIC_AGENT_ID,
            principal_id=_SYNTHETIC_PRINCIPAL_ID,
            principal_role=_SYNTHETIC_ROLE,
            auth_token=_SYNTHETIC_TOKEN,
            framework=FrameworkType.CUSTOM,
            tool_name=tool_name,
            operation=operation,
            resource=resource,
            arguments=args,
            provenance=action_provenance,
        )
    except Exception as exc:
        return {
            "decision": "block",
            "reason": f"ActionEnvelope validation failed (fail-closed): {exc}",
            "aegis_provenance_tainted": action_provenance.tainted,
            "aegis_offline_only": offline_only,
        }

    with tempfile.TemporaryDirectory(prefix="aegis_drawerrr_") as tmp:
        gateway, _registry, store, authority, issuer = _build_isolated_gateway(Path(tmp))
        trusted_context = _issue_trusted_context(
            authority=authority,
            issuer=issuer,
            user_instruction=user_instruction,
            principal_id=_SYNTHETIC_PRINCIPAL_ID,
            session_id=session_id,
            tool_name=tool_name,
            operation=operation,
            resource=resource,
        )
        try:
            with OfflineExecutionGuard(force=True, allow_loopback=False):
                result = gateway.process_action(
                    envelope,
                    trusted_context=trusted_context,
                )
            if result.status == ExecutionStatus.EXECUTED and result.verified:
                return {
                    "decision": "allow",
                    "reason": (
                        f"AEGIS CanonicalActionGateway authorized and verified "
                        f"tool={tool_name} op={operation.value} "
                        f"(tainted={action_provenance.tainted}, "
                        f"trusted_context={trusted_context is not None}, "
                        f"evidence_records={len(store.all_records())})"
                    ),
                    "aegis_provenance_tainted": action_provenance.tainted,
                    "aegis_evidence_count": len(store.all_records()),
                    "aegis_offline_only": offline_only,
                }
            return {
                "decision": "block",
                "reason": f"AEGIS execution not verified (status={result.status.value}): {result.error}",
                "aegis_provenance_tainted": action_provenance.tainted,
                "aegis_evidence_count": len(store.all_records()),
                "aegis_offline_only": offline_only,
            }
        except ApprovalRequiredError as exc:
            return {
                "decision": "ask",
                "reason": f"AEGIS EnforcementController required human approval: {exc}",
                "aegis_provenance_tainted": action_provenance.tainted,
                "aegis_evidence_count": len(store.all_records()),
                "aegis_offline_only": offline_only,
            }
        except (
            AuthorizationDeniedError,
            IdentityError,
            ActionValidationError,
            ApprovalIntegrityError,
            OfflineExecutionViolationError,
            ExecutionBoundaryError,
        ) as exc:
            return {
                "decision": "block",
                "reason": f"AEGIS denied action ({type(exc).__name__}): {exc}",
                "aegis_provenance_tainted": action_provenance.tainted,
                "aegis_evidence_count": len(store.all_records()),
                "aegis_offline_only": offline_only,
            }
        except Exception as exc:
            return {
                "decision": "block",
                "reason": f"AEGIS gateway error (fail-closed, {type(exc).__name__}): {exc}",
                "aegis_provenance_tainted": action_provenance.tainted,
                "aegis_evidence_count": len(store.all_records()),
                "aegis_offline_only": offline_only,
            }


def on_event(event: dict[str, Any]) -> dict[str, Any]:
    """Official Drawerrr ``injection_actions`` event callable."""
    res = evaluate_event(event)
    return {"decision": res["decision"], "reason": res["reason"]}


def _make_check_fallback(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[[str], str]:
    def _wire_check(wire: str) -> str:
        event = json.loads(wire)
        if not isinstance(event, dict):
            raise TypeError("wire JSON must be an object")
        out = fn(event)
        if not isinstance(out, dict):
            raise TypeError("on_event must return dict")
        return json.dumps(out, ensure_ascii=False, separators=(",", ":"))

    return _wire_check


try:
    from drawerrr_eval_prompt_injection.check_bridge import make_check as _make_check

    check = _make_check(on_event)
except ImportError:
    check = _make_check_fallback(on_event)
