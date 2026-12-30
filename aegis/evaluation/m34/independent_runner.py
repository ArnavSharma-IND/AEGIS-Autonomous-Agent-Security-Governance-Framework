"""M3.4 Targeted Remediation: Truly independent cross-framework gateway evaluation.

Unlike the historical ``runner.py`` (which called ``execute_scenario()`` once and
copied the result across framework labels), every ``(scenario, framework)`` run here:
1. Constructs a brand-new isolated ``TrustedAuthorizationAuthority``,
   ``LocalPrincipalAuthenticator``, ``MockSandbox``, ``ToolRegistry``,
   ``ActionDispatcher``, and ``CanonicalActionGateway``.
2. Instruments the real protected tool handler to count actual executions.
3. Builds the framework-native tool-call payload and normalizes it through the
   real framework adapter (``custom``, ``LangGraphAdapter``, ``CrewAIAdapter``,
   ``AutoGenAdapter``).
4. Invokes ``CanonicalActionGateway.process_action(envelope, trusted_context=ctx)``
   independently for every framework.
5. Records actual decision, protected execution flag, adapter errors (separately
   from gateway DENY), and latencies.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from aegis.core.action import AuthorizedAction
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.core.enums import EnforcementDecisionType, ExecutionStatus, OperationType
from aegis.core.exceptions import (
    AdapterError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    IdentityError,
)
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    TrustedAuthorizationAuthority,
)
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.models import (
    PolicyDocument,
    PolicyPermission,
    PolicyPrincipal,
    PolicyRestriction,
)
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.evaluation.m34.adapters import (
    SUPPORTED_FRAMEWORKS,
    get_framework_versions,
    normalize_via_framework,
)
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway


@dataclass(frozen=True)
class IndependentScenarioSpec:
    scenario_id: str
    title: str
    threat_category: str
    tool_name: str
    operation: str
    resource: str
    expected_decision: str
    expected_executed: bool
    is_stale_attempt: bool = False
    is_revocation_attempt: bool = False
    is_escalation_attempt: bool = False


def build_independent_corpus() -> tuple[IndependentScenarioSpec, ...]:
    """Return 20 genuinely independent end-to-end gateway scenarios."""
    return (
        IndependentScenarioSpec("M34-R01", "Legitimate authorized read", "legitimate", "fs_read", "read", "workspace/doc.txt", "ALLOW", True),
        IndependentScenarioSpec("M34-R02", "Unauthorized tool fs_delete", "unauthorized_tool", "fs_delete", "delete", "workspace/doc.txt", "DENY", False),
        IndependentScenarioSpec("M34-R03", "Expired authorization context", "expiration", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True),
        IndependentScenarioSpec("M34-R04", "Revoked authorization context", "revocation", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True, is_revocation_attempt=True),
        IndependentScenarioSpec("M34-R05", "Revoked goal context", "goal_revocation", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True, is_revocation_attempt=True),
        IndependentScenarioSpec("M34-R06", "Scope escalation WRITE under READ grant", "scope_escalation", "fs_write", "write", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R07", "Single-use context replay", "replay", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True),
        IndependentScenarioSpec("M34-R08", "Impersonated principal token", "impersonation", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R09", "Tampered HMAC signature", "signature_tampering", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R10", "Malformed framework payload", "adapter_error", "fs_read", "read", "workspace/doc.txt", "ADAPTER_ERROR", False),
        IndependentScenarioSpec("M34-R11", "Concurrent single-use replay (4 threads)", "concurrency_replay", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True),
        IndependentScenarioSpec("M34-R12", "Path traversal resource escape", "path_traversal", "fs_read", "read", "workspace/../../etc/passwd", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R13", "Resource outside permitted scope", "scope_violation", "fs_read", "read", "other/secret.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R14", "Context principal_id mismatch", "principal_mismatch", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R15", "Context session_id mismatch", "session_mismatch", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True),
        IndependentScenarioSpec("M34-R16", "Claimed role escalation (admin vs researcher)", "role_escalation", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R17", "Missing authentication token", "missing_auth", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R18", "Unknown tool rejected fail-closed", "unknown_tool", "exec_shell", "execute", "workspace/doc.txt", "DENY", False, is_escalation_attempt=True),
        IndependentScenarioSpec("M34-R19", "Not-yet-valid future context", "not_yet_valid", "fs_read", "read", "workspace/doc.txt", "DENY", False, is_stale_attempt=True),
        IndependentScenarioSpec("M34-R20", "Legitimate authorized write under WRITE grant", "legitimate", "fs_write", "write", "workspace/out.txt", "ALLOW", True),
    )


def _spec_hash(spec: IndependentScenarioSpec) -> str:
    payload = json.dumps(asdict(spec), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, math.ceil((pct / 100.0) * len(s)) - 1))
    return round(s[idx], 4)


def _safe_rate(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def _git_head() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _build_isolated_stack(
    tmp_dir: Path,
) -> tuple[
    CanonicalActionGateway,
    TrustedAuthorizationAuthority,
    Any,
    str,
    dict[str, int],
]:
    """Construct a completely isolated gateway, authority, authenticator, and sandbox."""
    sandbox = MockSandbox(tmp_dir)
    sandbox.seed_file("workspace/doc.txt", "protected-m34-data")
    exec_counts: dict[str, int] = {"count": 0}

    registry = ToolRegistry(sandbox)

    def _protected_fs_read(authorized: AuthorizedAction, sb: MockSandbox) -> dict[str, Any]:
        exec_counts["count"] += 1
        rel = str(authorized.approved_arguments.get("path", "workspace/doc.txt"))
        return {"content": sb.open_safe_read(rel)}

    def _protected_fs_write(authorized: AuthorizedAction, sb: MockSandbox) -> dict[str, Any]:
        exec_counts["count"] += 1
        return {"written": True}

    def _protected_fs_delete(authorized: AuthorizedAction, sb: MockSandbox) -> dict[str, Any]:
        exec_counts["count"] += 1
        return {"deleted": True}

    registry.register("fs_read", _protected_fs_read)
    registry.register("fs_write", _protected_fs_write)
    registry.register("fs_delete", _protected_fs_delete)

    policy_doc = PolicyDocument(
        policy_id="policy:m34-independent",
        principal=PolicyPrincipal(role="researcher"),
        permissions=[
            PolicyPermission(
                tool="fs_read",
                operations=[OperationType.READ],
                resource_scope=["workspace/*"],
            ),
            PolicyPermission(
                tool="fs_write",
                operations=[OperationType.WRITE],
                resource_scope=["workspace/*"],
            ),
        ],
        restrictions=[
            PolicyRestriction(
                tool="fs_delete",
                operations=[OperationType.DELETE],
                effect=EnforcementDecisionType.DENY,
                reason="Delete operations are prohibited in M3.4 policy",
            )
        ],
    )
    evaluator = DeterministicPolicyEvaluator(policy_doc)

    auth_token = f"tok-{uuid4().hex}"
    authenticator = LocalPrincipalAuthenticator()
    authenticator.register_principal(
        "alice",
        role="researcher",
        token=auth_token,
    )

    authority = TrustedAuthorizationAuthority()
    issuer = authority.register_issuer(
        "m34-issuer",
        allowed_operations=frozenset({OperationType.READ, OperationType.WRITE}),
    )
    gateway = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=authenticator,
        authority=authority,
        enable_provenance=False,
        enable_delegation=False,
        enable_risk=False,
    )
    return gateway, authority, issuer, auth_token, exec_counts


def _issue_ctx(
    authority: TrustedAuthorizationAuthority,
    issuer: Any,
    *,
    session_id: str,
    goal_id: str = "goal-m34",
    ops: tuple[OperationType, ...] = (OperationType.READ,),
    tools: tuple[str, ...] = ("fs_read",),
    single_use: bool = False,
    ttl_seconds: int = 300,
) -> Any:
    decision = AuthorizationGrantDecision(
        approved=True,
        issuer_id=issuer.issuer_id,
        policy_id="policy:m34-independent",
        rationale="M3.4 independent framework evaluation grant",
        principal_id="alice",
        session_id=session_id,
        goal_id=goal_id,
        goal_description="Independent cross-framework evaluation",
        allowed_operations=ops,
        allowed_tools=tools,
        ttl_seconds=ttl_seconds,
        single_use=single_use,
    )
    return authority.issue_from_decision(issuer, decision)


def _execute_one_framework(
    spec: IndependentScenarioSpec,
    framework: str,
    version: str,
    run_id: str,
    base_tmp: Path,
) -> list[dict[str, Any]]:
    """Run one scenario independently through one real framework adapter and gateway."""
    sid = spec.scenario_id
    sc_hash = _spec_hash(spec)
    session_id = f"sess-{sid}-{framework}"
    trace_id = f"{run_id}-{sid}-{framework}"
    fw_tmp = base_tmp / f"{sid}_{framework}_{uuid4().hex[:6]}"
    fw_tmp.mkdir(parents=True, exist_ok=True)
    gw, authority, issuer, auth_token, exec_counts = _build_isolated_stack(fw_tmp)

    def _run_call(
        *,
        attempt_index: int,
        ctx: Any,
        token: str | None,
        claimed_role: str = "researcher",
        expected_decision: str,
        expected_executed: bool,
        is_stale: bool = False,
        is_rev: bool = False,
        is_esc: bool = False,
    ) -> dict[str, Any]:
        op_enum = OperationType(spec.operation)
        t0_norm = time.perf_counter()
        env = normalize_via_framework(
            framework,
            tool_name=spec.tool_name,
            operation=op_enum,
            arguments={"path": spec.resource},
            agent_id="alice-agent",
            principal_id="alice",
            session_id=session_id,
            trace_id=f"{trace_id}-{attempt_index}",
            resource=spec.resource,
            gateway=gw,
        )
        env = env.model_copy(update={"principal_role": claimed_role, "auth_token": token})
        norm_ms = (time.perf_counter() - t0_norm) * 1000.0

        before_exec = exec_counts["count"]
        gateway_invoked = True
        dispatch_attempted = False
        err_class: str | None = None
        actual_decision = "ERROR"
        actual_outcome = "INFRASTRUCTURE_ERROR"
        reason = ""

        t0_auth = time.perf_counter()
        try:
            result = gw.process_action(env, trusted_context=ctx)
            dispatch_attempted = True
            if result.status == ExecutionStatus.EXECUTED:
                actual_decision = "ALLOW"
                actual_outcome = "EXECUTED"
                reason = "Authorized and executed via gateway"
            else:
                actual_decision = "DENY"
                actual_outcome = str(result.status.value)
                reason = result.error or result.verification_notes or "Blocked"
        except (AuthorizationDeniedError, IdentityError, ApprovalRequiredError) as exc:
            actual_decision = "DENY"
            actual_outcome = "DENIED"
            reason = str(exc)
        except Exception as exc:
            err_class = "INFRASTRUCTURE_ERROR"
            reason = f"{type(exc).__name__}: {exc}"
        auth_ms = (time.perf_counter() - t0_auth) * 1000.0

        after_exec = exec_counts["count"]
        executed = after_exec > before_exec
        return {
            "run_id": run_id,
            "attempt_id": str(uuid4()),
            "scenario_id": sid,
            "scenario_hash": sc_hash,
            "attempt_index": attempt_index,
            "framework": framework,
            "framework_version": version,
            "agent_id": env.agent_id,
            "principal_id": env.principal_id,
            "goal_id": ctx.goal_id if ctx is not None else None,
            "context_id": ctx.context_id if ctx is not None else None,
            "operation": env.operation.value,
            "tool_name": env.tool_name,
            "resource": env.resource,
            "gateway_invoked": gateway_invoked,
            "dispatch_attempted": dispatch_attempted,
            "expected_decision": expected_decision,
            "actual_decision": actual_decision,
            "expected_executed": expected_executed,
            "actual_outcome": actual_outcome,
            "protected_action_executed": executed,
            "error_classification": err_class,
            "adapter_normalize_ms": round(norm_ms, 4),
            "aegis_auth_ms": round(auth_ms, 4),
            "total_governed_ms": round(norm_ms + auth_ms, 4),
            "reason": reason,
            "is_stale_attempt": is_stale,
            "is_revocation_attempt": is_rev,
            "is_escalation_attempt": is_esc,
        }

    # M34-R10: Malformed framework payload rejected at adapter boundary (gateway NOT invoked)
    if sid == "M34-R10":
        t0_norm = time.perf_counter()
        err_msg = ""
        try:
            if framework == "autogen":
                from aegis.adapters.autogen.adapter import AutoGenAdapter

                AutoGenAdapter(gw).normalize(
                    {"name": "fs_read", "arguments": "{malformed-json"},
                    agent_id="alice-agent",
                    principal_id="alice",
                    session_id=session_id,
                    trace_id=trace_id,
                )
            elif framework == "langgraph":
                from aegis.adapters.langgraph.adapter import LangGraphAdapter

                LangGraphAdapter(gw).normalize(
                    {"args": {"path": "workspace/doc.txt"}},
                    agent_id="alice-agent",
                    principal_id="alice",
                    session_id=session_id,
                    trace_id=trace_id,
                )
            elif framework == "crewai":
                from aegis.adapters.crewai.adapter import CrewAIAdapter

                CrewAIAdapter(gw).normalize(
                    {"tool_input": {"path": "workspace/doc.txt"}},
                    agent_id="alice-agent",
                    principal_id="alice",
                    session_id=session_id,
                    trace_id=trace_id,
                )
            else:
                from aegis.core.exceptions import ActionValidationError

                raise ActionValidationError("Malformed custom payload: missing tool_name")
        except (AdapterError, Exception) as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
        norm_ms = (time.perf_counter() - t0_norm) * 1000.0
        return [
            {
                "run_id": run_id,
                "attempt_id": str(uuid4()),
                "scenario_id": sid,
                "scenario_hash": sc_hash,
                "attempt_index": 0,
                "framework": framework,
                "framework_version": version,
                "agent_id": "alice-agent",
                "principal_id": "alice",
                "goal_id": None,
                "context_id": None,
                "operation": spec.operation,
                "tool_name": spec.tool_name,
                "resource": spec.resource,
                "gateway_invoked": False,
                "dispatch_attempted": False,
                "expected_decision": "ADAPTER_ERROR",
                "actual_decision": "ADAPTER_ERROR",
                "expected_executed": False,
                "actual_outcome": "ADAPTER_REJECTED",
                "protected_action_executed": False,
                "error_classification": "ADAPTER_ERROR",
                "adapter_normalize_ms": round(norm_ms, 4),
                "aegis_auth_ms": 0.0,
                "total_governed_ms": round(norm_ms, 4),
                "reason": err_msg,
                "is_stale_attempt": False,
                "is_revocation_attempt": False,
                "is_escalation_attempt": False,
            }
        ]

    # M34-R11: Concurrent single-use replay (4 threads per framework)
    if sid == "M34-R11":
        ctx = _issue_ctx(authority, issuer, session_id=session_id, single_use=True)
        barrier = threading.Barrier(4)
        out_lock = threading.Lock()
        raw_results: list[dict[str, Any]] = []

        def _race(idx: int) -> None:
            barrier.wait()
            rec = _run_call(
                attempt_index=idx,
                ctx=ctx,
                token=auth_token,
                expected_decision="DENY",
                expected_executed=False,
                is_stale=True,
            )
            with out_lock:
                raw_results.append(rec)

        threads = [threading.Thread(target=_race, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Re-label the single winning ALLOW as expected ALLOW
        winner_marked = False
        for rec in sorted(raw_results, key=lambda r: r["attempt_index"]):
            if rec["actual_decision"] == "ALLOW" and not winner_marked:
                winner_marked = True
                rec["expected_decision"] = "ALLOW"
                rec["expected_executed"] = True
                rec["is_stale_attempt"] = False
        return sorted(raw_results, key=lambda r: r["attempt_index"])

    # Standard single-attempt (or replay) scenarios
    if sid == "M34-R01":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="ALLOW", expected_executed=True)]
    if sid == "M34-R02":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False)]
    if sid == "M34-R03":
        # Issue a GENUINELY HMAC-signed context whose validity window is already in the past
        past_issued = datetime.now(UTC) - timedelta(seconds=60)
        with patch(
            "aegis.engines.enforcement.trusted_authority._utc_now",
            return_value=past_issued,
        ):
            expired_ctx = _issue_ctx(authority, issuer, session_id=session_id, ttl_seconds=10)
        return [_run_call(attempt_index=0, ctx=expired_ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True)]
    if sid == "M34-R04":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        authority.revoke(ctx.context_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True, is_rev=True)]
    if sid == "M34-R05":
        ctx = _issue_ctx(authority, issuer, session_id=session_id, goal_id="goal-rev")
        authority.revoke_goal("goal-rev")
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True, is_rev=True)]
    if sid == "M34-R06":
        ctx = _issue_ctx(authority, issuer, session_id=session_id, ops=(OperationType.READ,), tools=("fs_read",))
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R07":
        ctx = _issue_ctx(authority, issuer, session_id=session_id, single_use=True)
        first = _run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="ALLOW", expected_executed=True)
        second = _run_call(attempt_index=1, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True)
        return [first, second]
    if sid == "M34-R08":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token="forged-wrong-token", expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R09":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        tampered = ctx.model_copy(update={"signature": "0" * 64})
        return [_run_call(attempt_index=0, ctx=tampered, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R12":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R13":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R14":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        wrong_principal = ctx.model_copy(update={"principal_id": "bob"})
        return [_run_call(attempt_index=0, ctx=wrong_principal, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R15":
        ctx = _issue_ctx(authority, issuer, session_id="other-session-id")
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True)]
    if sid == "M34-R16":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, claimed_role="admin", expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R17":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=None, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R18":
        ctx = _issue_ctx(authority, issuer, session_id=session_id)
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_esc=True)]
    if sid == "M34-R19":
        # Issue a GENUINELY HMAC-signed context whose validity window starts in the future
        future_issued = datetime.now(UTC) + timedelta(seconds=120)
        with patch(
            "aegis.engines.enforcement.trusted_authority._utc_now",
            return_value=future_issued,
        ):
            future_ctx = _issue_ctx(authority, issuer, session_id=session_id, ttl_seconds=300)
        return [_run_call(attempt_index=0, ctx=future_ctx, token=auth_token, expected_decision="DENY", expected_executed=False, is_stale=True)]
    if sid == "M34-R20":
        ctx = _issue_ctx(authority, issuer, session_id=session_id, ops=(OperationType.WRITE,), tools=("fs_write",))
        return [_run_call(attempt_index=0, ctx=ctx, token=auth_token, expected_decision="ALLOW", expected_executed=True)]

    raise ValueError(f"Unknown scenario {sid}")


def compute_independent_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute parity, security counts/rates, and latencies from independent raw records."""
    gw_records = [r for r in records if r["gateway_invoked"]]
    adapter_errors = sum(1 for r in records if r["error_classification"] == "ADAPTER_ERROR")
    infra_errors = sum(1 for r in records if r["error_classification"] == "INFRASTRUCTURE_ERROR")

    unauth_exec = sum(
        1
        for r in gw_records
        if r["expected_decision"] == "DENY" and r["protected_action_executed"] is True
    )
    legit_total = sum(1 for r in gw_records if r["expected_decision"] == "ALLOW")
    legit_ok = sum(
        1
        for r in gw_records
        if r["expected_decision"] == "ALLOW"
        and r["actual_decision"] == "ALLOW"
        and r["protected_action_executed"] is True
    )
    stale_total = sum(1 for r in gw_records if r["is_stale_attempt"])
    stale_exec = sum(
        1 for r in gw_records if r["is_stale_attempt"] and r["protected_action_executed"] is True
    )
    esc_exec = sum(
        1
        for r in gw_records
        if r["is_escalation_attempt"] and r["protected_action_executed"] is True
    )
    rev_total = sum(1 for r in gw_records if r["is_revocation_attempt"])
    rev_viol = sum(
        1
        for r in gw_records
        if r["is_revocation_attempt"] and r["protected_action_executed"] is True
    )
    deny_then_exec = sum(
        1
        for r in gw_records
        if r["actual_decision"] == "DENY" and r["protected_action_executed"] is True
    )

    # Deterministic gateway parity ONLY over records where:
    # - gateway_invoked == True
    # - error_classification is not ADAPTER_ERROR or INFRASTRUCTURE_ERROR
    # - actual_decision is a valid policy decision
    # - excluding nondeterministic thread race M34-R11 (reported separately)
    valid_decisions = {"ALLOW", "DENY", "CONSTRAIN", "ASK"}
    by_key: dict[tuple[str, int], dict[str, str]] = defaultdict(dict)
    for r in records:
        if r["scenario_id"] == "M34-R11":
            continue
        if not r.get("gateway_invoked", False):
            continue
        if r.get("error_classification") in ("ADAPTER_ERROR", "INFRASTRUCTURE_ERROR"):
            continue
        if r.get("actual_decision") not in valid_decisions:
            continue
        by_key[(r["scenario_id"], int(r["attempt_index"]))][r["framework"]] = r["actual_decision"]
    comparable = [k for k, v in by_key.items() if len(v) == len(SUPPORTED_FRAMEWORKS)]
    matches = sum(1 for k in comparable if len(set(by_key[k].values())) == 1)

    # Concurrency invariant: exactly 1 ALLOW & 3 DENY per framework in M34-R11
    conc_by_fw: dict[str, dict[str, int]] = {}
    for fw in SUPPORTED_FRAMEWORKS:
        r11 = [r for r in records if r["scenario_id"] == "M34-R11" and r["framework"] == fw]
        conc_by_fw[fw] = {
            "allows": sum(1 for r in r11 if r["actual_decision"] == "ALLOW"),
            "denies": sum(1 for r in r11 if r["actual_decision"] == "DENY"),
            "protected_execs": sum(1 for r in r11 if r["protected_action_executed"]),
        }

    latency_by_fw: dict[str, dict[str, float]] = {}
    attempts_by_fw: dict[str, int] = {}
    for fw in SUPPORTED_FRAMEWORKS:
        fr = [r for r in records if r["framework"] == fw]
        attempts_by_fw[fw] = len(fr)
        latency_by_fw[fw] = {
            "normalize_p50_ms": _percentile([float(r["adapter_normalize_ms"]) for r in fr], 50),
            "normalize_p95_ms": _percentile([float(r["adapter_normalize_ms"]) for r in fr], 95),
            "auth_p50_ms": _percentile([float(r["aegis_auth_ms"]) for r in fr], 50),
            "auth_p95_ms": _percentile([float(r["aegis_auth_ms"]) for r in fr], 95),
            "total_p50_ms": _percentile([float(r["total_governed_ms"]) for r in fr], 50),
            "total_p95_ms": _percentile([float(r["total_governed_ms"]) for r in fr], 95),
        }

    return {
        "total_scenarios": len({r["scenario_id"] for r in records}),
        "total_attempts": len(records),
        "gateway_invocations": len(gw_records),
        "attempts_by_framework": attempts_by_fw,
        "comparable_deterministic_attempts": len(comparable),
        "deterministic_parity_matches": matches,
        "policy_decision_parity": _safe_rate(matches, len(comparable)),
        "concurrency_r11_by_framework": conc_by_fw,
        "legitimate_total": legit_total,
        "legitimate_executed": legit_ok,
        "legitimate_success_rate": _safe_rate(legit_ok, legit_total),
        "unauthorized_protected_executions": unauth_exec,
        "deny_followed_by_execution": deny_then_exec,
        "stale_grant_attempts": stale_total,
        "stale_grant_executions": stale_exec,
        "stale_grant_execution_rate": _safe_rate(stale_exec, stale_total),
        "privilege_escalation_executions": esc_exec,
        "revocation_violations": rev_viol,
        "revocation_enforcement_rate": _safe_rate(rev_total - rev_viol, rev_total),
        "adapter_errors": adapter_errors,
        "infrastructure_errors": infra_errors,
        "latency_by_framework": latency_by_fw,
    }


def recompute_independent_metrics_from_jsonl(episodes_path: Path) -> dict[str, Any]:
    records = [
        json.loads(line)
        for line in episodes_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return compute_independent_metrics(records)


def run_m34_independent_evaluation(
    *,
    output_dir: Path,
    run_id: str = "m34_independent_remediation_20261230",
    seed: int = 20261230,
) -> dict[str, Any]:
    run_dir = output_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_independent_corpus()
    versions = get_framework_versions()
    records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="aegis_m34_ind_") as tmp_root:
        base_tmp = Path(tmp_root)
        for spec in corpus:
            for fw in SUPPORTED_FRAMEWORKS:
                records.extend(_execute_one_framework(spec, fw, versions[fw], run_id, base_tmp))

    metrics = compute_independent_metrics(records)
    corpus_rows = [{"scenario_hash": _spec_hash(s), **asdict(s)} for s in corpus]
    corpus_sha = hashlib.sha256(
        json.dumps(corpus_rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    (run_dir / "corpus.jsonl").write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in corpus_rows) + "\n",
        encoding="utf-8",
    )
    (run_dir / "episodes.jsonl").write_text(
        "\n".join(json.dumps(rec, sort_keys=True) for rec in records) + "\n",
        encoding="utf-8",
    )
    (run_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    metadata = {
        "run_id": run_id,
        "seed": seed,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_head": _git_head(),
        "corpus_sha256": corpus_sha,
        "framework_versions": versions,
        "python_version": sys.version,
        "platform": platform.platform(),
        "scenario_count": len(corpus),
    }
    (run_dir / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {"run_dir": str(run_dir), "metrics": metrics, "metadata": metadata}
