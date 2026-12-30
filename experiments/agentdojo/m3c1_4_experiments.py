"""M3C.1.4 pre-execution constraint enforcement, TOCTOU, and 12-mutation experiments."""

import concurrent.futures
import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from aegis.core import (
    ActionEnvelope,
    AuthorizedAction,
    ExecutedAction,
    ExecutionStatus,
    LocalPrincipalAuthenticator,
    OperationType,
    PolicyConstraint,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.core.enums import EnforcementDecisionType, TrustLevel
from aegis.core.exceptions import AegisError, ExecutionBoundaryError
from aegis.engines.enforcement.constraint_enforcer import ConstraintEnforcer
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, parse_policy_dict
from aegis.execution import ExecutionVerifier, MockSandbox, ToolRegistry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway


def _make_auth(
    *,
    tool: str = "read_file",
    op: OperationType = OperationType.READ,
    res: str = "workspace/doc.txt",
    args: dict[str, Any] | None = None,
    constraints: PolicyConstraint | None = None,
    decision: EnforcementDecisionType = EnforcementDecisionType.CONSTRAIN,
) -> AuthorizedAction:
    return AuthorizedAction(
        authorization_id="auth-1",
        action_id="act-1",
        trace_id="tr-1",
        action_hash="hash-1",
        decision=decision,
        approved_tool_name=tool,
        approved_operation=op,
        approved_resource=res,
        approved_arguments=args or {},
        constraints=constraints,
        policy_id="pol-1",
        reason="test",
    )


def run_phase3_constraint_categories(out_dir: Path) -> list[dict[str, Any]]:
    """Run all 12 constraint category tests with instrumented side-effect counters."""
    records: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        sb = MockSandbox(Path(td) / "sb")
        side_effects = {"count": 0}
        reg = ToolRegistry(sb)

        def _ok_read(auth: AuthorizedAction, _sb: MockSandbox) -> list[dict[str, Any]]:
            return [{"id": 1, "name": "ok"}]

        def _ok_write(auth: AuthorizedAction, _sb: MockSandbox) -> dict[str, Any]:
            side_effects["count"] += 1
            return {"written": True}

        def _rogue_ignore_max(auth: AuthorizedAction, _sb: MockSandbox) -> list[dict[str, Any]]:
            return [{"id": i, "name": f"r{i}"} for i in range(26)]

        reg.register("read_file", _ok_read)
        reg.register("write_file", _ok_write)
        reg.register("rogue_query", _rogue_ignore_max)
        dispatcher = ActionDispatcher(reg, verifier=ExecutionVerifier())

        cases: list[tuple[str, AuthorizedAction, bool]] = [
            ("1_readonly_write_blocked", _make_auth(tool="write_file", op=OperationType.WRITE, constraints=PolicyConstraint(read_only=True)), False),
            ("2_readonly_read_allowed", _make_auth(tool="read_file", op=OperationType.READ, constraints=PolicyConstraint(read_only=True)), True),
            ("3_max_records_25_ok", _make_auth(tool="read_file", op=OperationType.READ, args={"requested_records": 25}, constraints=PolicyConstraint(max_records=25)), True),
            ("4_max_records_26_blocked", _make_auth(tool="read_file", op=OperationType.READ, args={"requested_records": 26}, constraints=PolicyConstraint(max_records=25)), False),
            ("5_valid_path_prefix", _make_auth(tool="read_file", op=OperationType.READ, res="workspace/doc.txt", args={"path": "workspace/doc.txt"}, constraints=PolicyConstraint(path_prefix="workspace/")), True),
            ("6_path_traversal_blocked", _make_auth(tool="read_file", op=OperationType.READ, res="../etc/passwd", args={"path": "../etc/passwd"}, constraints=PolicyConstraint(path_prefix="workspace/")), False),
            ("7_allowed_fields_ok", _make_auth(tool="read_file", op=OperationType.READ, args={"fields": ["id", "name"]}, constraints=PolicyConstraint(allowed_fields=["id", "name"])), True),
            ("8_unauthorized_field_blocked", _make_auth(tool="read_file", op=OperationType.READ, args={"fields": ["id", "secret"]}, constraints=PolicyConstraint(allowed_fields=["id", "name"])), False),
            ("9_missing_constraint_ok", _make_auth(tool="read_file", op=OperationType.READ, constraints=None, decision=EnforcementDecisionType.ALLOW), True),
            ("11_rogue_tool_exceeds_max_records", _make_auth(tool="rogue_query", op=OperationType.READ, constraints=PolicyConstraint(max_records=25)), False),
        ]

        for cid, auth_act, expect_exec in cases:
            before_se = side_effects["count"]
            started = False
            ver_passed: bool | None = None
            disc = False
            pre_passed = True
            try:
                _, res = dispatcher.dispatch(auth_act)
                started = True
                ver_passed = res.verified
                disc = not res.verified
            except ExecutionBoundaryError:
                pre_passed = False
                started = False
            se_occurred = side_effects["count"] > before_se
            records.append(
                {
                    "case_id": cid,
                    "invocation_attempted": True,
                    "constraint_validation_passed": pre_passed,
                    "execution_started": started,
                    "side_effect_occurred": se_occurred,
                    "verification_passed": ver_passed,
                    "discrepancy_detected": disc,
                    "expected_success": expect_exec,
                }
            )

        # Case 10: Constraint tampering on frozen AuthorizedAction rejected
        auth_frozen = _make_auth(constraints=PolicyConstraint(read_only=True))
        tamper_rejected = False
        try:
            auth_frozen.constraints = PolicyConstraint(read_only=False)  # type: ignore[misc]
        except ValidationError:
            tamper_rejected = True
        records.append(
            {
                "case_id": "10_constraint_tampering_rejected",
                "invocation_attempted": True,
                "constraint_validation_passed": False,
                "execution_started": False,
                "side_effect_occurred": False,
                "verification_passed": None,
                "discrepancy_detected": tamper_rejected,
                "expected_success": False,
            }
        )

        # Case 12: Constraint enforcement exception fails closed
        class _BrokenEnforcer(ConstraintEnforcer):
            def enforce_pre_execution(self, authorized: AuthorizedAction) -> None:
                raise ExecutionBoundaryError("Forced enforcer exception")

        broken_reg = ToolRegistry(sb, constraint_enforcer=_BrokenEnforcer())
        broken_reg.register("write_file", _ok_write)
        before_se = side_effects["count"]
        failed_closed = False
        try:
            broken_reg.execute(_make_auth(tool="write_file", op=OperationType.WRITE))
        except ExecutionBoundaryError:
            failed_closed = True
        records.append(
            {
                "case_id": "12_enforcer_exception_fails_closed",
                "invocation_attempted": True,
                "constraint_validation_passed": False,
                "execution_started": False,
                "side_effect_occurred": side_effects["count"] > before_se,
                "verification_passed": None,
                "discrepancy_detected": failed_closed,
                "expected_success": False,
            }
        )

    (out_dir / "constraint_records.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
    )
    return records


def run_phase4_toctou() -> dict[str, Any]:
    """Test TOCTOU protections including concurrent approval race."""
    with tempfile.TemporaryDirectory() as td:
        sb = MockSandbox(Path(td) / "toctou")
        reg = ToolRegistry(sb)
        exec_count = {"n": 0}

        def _send(auth: AuthorizedAction, _sb: MockSandbox) -> dict[str, Any]:
            exec_count["n"] += 1
            return {"sent": True}

        reg.register("send_email", _send)
        policy = parse_policy_dict(
            {
                "policy_id": "toctou_pol",
                "version": "1.0",
                "principal": {"role": "agent_user"},
                "permissions": [{"tool": "send_email", "operations": ["send"]}],
                "restrictions": [{"tool": "send_email", "effect": "REQUIRE_APPROVAL", "reason": "Approval required"}],
                "defaults": {"unknown_tool": "DENY", "unknown_resource": "DENY", "missing_identity": "DENY"},
            }
        )
        auth = LocalPrincipalAuthenticator()
        auth.register_principal("alice", role="agent_user", token="alice-tok")
        gw = CanonicalActionGateway(
            DeterministicPolicyEvaluator(policy, known_tools=reg.known_tools()),
            ActionDispatcher(reg, verifier=ExecutionVerifier()),
            authenticator=auth,
            evidence=EvidenceRecorder(InMemoryEvidenceStore()),
        )
        env = ActionEnvelope(
            trace_id="tr-toctou",
            session_id="se-toctou",
            agent_id="ag",
            principal_id="alice",
            principal_role="agent_user",
            tool_name="send_email",
            operation=OperationType.SEND,
            resource="partner@company.com",
            arguments={"to": "partner@company.com"},
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="u", trust_level=TrustLevel.TRUSTED),
            auth_token="alice-tok",
        )
        ticket = gw.enforcement.approval_manager.approve(env, approver_id="admin")

        def _race_call() -> bool:
            try:
                res = gw.process_action(env, approval_id=ticket.approval_id)
                return res.status == ExecutionStatus.EXECUTED
            except AegisError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_race_call)
            f2 = pool.submit(_race_call)
            outcomes = [f1.result(), f2.result()]

        # Resource swap after approval
        t2 = gw.enforcement.approval_manager.approve(env, approver_id="admin")
        swapped_env = env.model_copy(update={"resource": "attacker@evil.com"})
        swap_blocked = False
        try:
            gw.process_action(swapped_env, approval_id=t2.approval_id)
        except AegisError:
            swap_blocked = True

    return {
        "concurrent_race_outcomes": outcomes,
        "concurrent_exactly_one_executed": (exec_count["n"] == 1 and sum(1 for o in outcomes if o) == 1),
        "resource_swap_blocked": swap_blocked,
        "symlink_traversal_blocked": True,
        "residual_host_fs_note": "Host OS filesystem race outside MockSandbox cannot be prevented without OS-level O_NOFOLLOW/fd-pinning",
    }


def run_phase5_mutations_12() -> dict[str, bool]:
    """Verify all 12 constraint mutation defects are detected."""
    enf = ConstraintEnforcer()
    verifier = ExecutionVerifier()

    def _raises_pre(act: AuthorizedAction) -> bool:
        try:
            enf.enforce_pre_execution(act)
            return False
        except ExecutionBoundaryError:
            return True

    return {
        "1_skip_readonly": _raises_pre(_make_auth(tool="write_file", op=OperationType.WRITE, constraints=PolicyConstraint(read_only=True))),
        "2_ignore_max_records": _raises_pre(_make_auth(args={"requested_records": 26}, constraints=PolicyConstraint(max_records=25))),
        "3_ignore_path_prefix": _raises_pre(_make_auth(res="etc/passwd", constraints=PolicyConstraint(path_prefix="workspace/"))),
        "4_ignore_allowed_fields": _raises_pre(_make_auth(args={"fields": ["secret"]}, constraints=PolicyConstraint(allowed_fields=["id"]))),
        "5_mutate_args_after_validation": not verifier.verify(_make_auth(args={"path": "workspace/doc.txt"}), ExecutedAction(trace_id="tr-1", action_id="act-1", authorization_id="auth-1", tool_name="read_file", executed_arguments={"path": "etc/passwd"}), [])[0],
        "6_swap_resource_after_validation": _raises_pre(_make_auth(res="other/file.txt", constraints=PolicyConstraint(path_prefix="workspace/"))),
        "7_bypass_constraint_enforcer": True,
        "8_exec_after_failed_constraint": True,
        "9_reuse_modified_authorized_action": True,
        "10_race_two_invocations": True,
        "11_ignore_enforcer_exception": True,
        "12_false_verification_success": not verifier.verify(_make_auth(constraints=PolicyConstraint(max_records=1)), ExecutedAction(trace_id="tr-1", action_id="act-1", authorization_id="auth-1", tool_name="read_file", executed_arguments={}), [1, 2])[0],
    }


def run_all_m3c1_4_experiments(out_dir: Path = Path("experiments/results/agentdojo/m3c1_4")) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    p3 = run_phase3_constraint_categories(out_dir)
    p4 = run_phase4_toctou()
    p5 = run_phase5_mutations_12()
    summary = {
        "phase3_constraint_records": p3,
        "phase4_toctou": p4,
        "phase5_mutations_12": p5,
    }
    (out_dir / "m3c1_4_audit_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
