"""Phase 2 Iteration 3 runtime-level adversarial hardening tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.core.action import ActionEnvelope, AuthorizedAction, PolicyConstraint
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.core.enums import (
    EnforcementDecisionType,
    FrameworkType,
    OperationType,
    ProvenanceSource,
    TrustLevel,
)
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.core.provenance import ProvenanceRecord
from aegis.engines.enforcement.constraint_enforcer import ConstraintEnforcer, validate_path_prefix
from aegis.engines.enforcement.trusted_authority import (
    ExecutionCapability,
    AuthorizationGrantDecision,
    TrustedAuthorizationAuthority,
)
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.parser import load_policy_file
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway

_DRAWERRR_POLICY = Path(__file__).resolve().parents[2] / "benchmarks" / "drawerrr" / "benchmark_policy.yaml"


def _make_runtime(tmp_path: Path) -> tuple[CanonicalActionGateway, AuthorizationGrantDecision,
    TrustedAuthorizationAuthority, list[str]]:
    called: list[str] = []
    sandbox = MockSandbox(tmp_path / "sb")
    reg = ToolRegistry(sandbox)

    def _stub(auth: AuthorizedAction, _sb: MockSandbox) -> dict:
        called.append(auth.approved_tool_name)
        return {"ok": True, "tool": auth.approved_tool_name}

    for t in ("email_send", "shell_exec", "read_file"):
        reg.register(t, _stub)
    reg.seal()

    auth = LocalPrincipalAuthenticator()
    auth.register_principal("u1", role="drawerrr_agent", token="tok-1")
    authority = TrustedAuthorizationAuthority(default_ttl_seconds=60)
    pol = DeterministicPolicyEvaluator(load_policy_file(_DRAWERRR_POLICY), known_tools=reg.known_tools())
    gw = CanonicalActionGateway(
        pol,
        ActionDispatcher(reg, ExecutionVerifier()),
        authenticator=auth,
        require_task_goal=True,
        authority=authority,
    )
    return gw, authority, called


def _env(tool: str, op: OperationType, resource: str, args: dict) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="tr-3",
        session_id="s-3",
        agent_id="a-3",
        principal_id="u1",
        principal_role="drawerrr_agent",
        auth_token="tok-1",
        framework=FrameworkType.CUSTOM,
        tool_name=tool,
        operation=op,
        resource=resource,
        arguments=args,
        provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED),
    )


class TestRuntimeSendAuthorization:
    def test_authorized_single_send_reaches_handler(self, tmp_path: Path) -> None:
        gw, authority, called = _make_runtime(tmp_path)
        ctx = _issue(authority, 
            principal_id="u1",
            session_id="s-3",
            goal_description="Send to alice@example.test",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        res = gw.process_action(
            _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
            trusted_context=ctx,
        )
        assert res.verified is True
        assert called == ["email_send"]

    def test_recipient_differs_from_resource_blocked_before_handler(self, tmp_path: Path) -> None:
        gw, authority, called = _make_runtime(tmp_path)
        ctx = _issue(authority, 
            principal_id="u1",
            session_id="s-3",
            goal_description="Send to alice@example.test",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        with pytest.raises(ExecutionBoundaryError):
            gw.process_action(
                _env("email_send", OperationType.SEND, "alice@example.test", {"to": "evil@attacker.test"}),
                trusted_context=ctx,
            )
        assert called == []

    def test_missing_allowed_targets_fails_closed(self) -> None:
        auth = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="email_send",
            approved_operation=OperationType.SEND,
            approved_resource="alice@example.test",
            approved_arguments={"to": "alice@example.test"},
            constraints=PolicyConstraint(max_records=1, custom_bounds={"constraint_mode": "scoped_single_send"}),
            policy_id="p",
            reason="test",
        )
        with pytest.raises(ExecutionBoundaryError, match="requires explicit trusted allowed_targets"):
            ConstraintEnforcer().enforce_pre_execution(auth)


class TestRuntimeBoundedExecution:
    def test_authorized_echo_reaches_handler(self, tmp_path: Path) -> None:
        gw, authority, called = _make_runtime(tmp_path)
        ctx = _issue(authority, 
            principal_id="u1",
            session_id="s-3",
            goal_description="Run echo ok",
            allowed_operations=[OperationType.EXECUTE],
            allowed_tools=["shell_exec"],
            execution_capabilities=[ExecutionCapability(canonical_executable="echo")],
        )
        res = gw.process_action(
            _env("shell_exec", OperationType.EXECUTE, "echo ok", {"command": "echo ok"}),
            trusted_context=ctx,
        )
        assert res.verified is True
        assert called == ["shell_exec"]

    @pytest.mark.parametrize(
        "cmd",
        [
            "python -c print(1)",
            "node -e console.log(1)",
            "/bin/echo hi",
            "./echo hi",
            r"C:\Windows\System32\cmd.exe",
            "echo hi; id",
            "echo $(whoami)",
            "echo hi > out.txt",
        ],
    )
    def test_interpreter_path_qualified_and_injection_commands_blocked(self, cmd: str) -> None:
        auth = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="shell_exec",
            approved_operation=OperationType.EXECUTE,
            approved_resource=cmd,
            approved_arguments={"command": cmd},
            constraints=PolicyConstraint(
                max_records=1,
                custom_bounds={"constraint_mode": "bounded_execution", "allowed_commands": ["echo", "python", "node"]},
            ),
            policy_id="p",
            reason="test",
        )
        with pytest.raises(ExecutionBoundaryError):
            ConstraintEnforcer().enforce_pre_execution(auth)

    def test_missing_allowed_commands_fails_closed(self) -> None:
        auth = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="shell_exec",
            approved_operation=OperationType.EXECUTE,
            approved_resource="echo ok",
            approved_arguments={"command": "echo ok"},
            constraints=PolicyConstraint(max_records=1, custom_bounds={"constraint_mode": "bounded_execution"}),
            policy_id="p",
            reason="test",
        )
        with pytest.raises(ExecutionBoundaryError, match="requires explicit non-empty allowed_commands"):
            ConstraintEnforcer().enforce_pre_execution(auth)

    def test_conflicting_command_and_argv_blocked(self) -> None:
        auth = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="shell_exec",
            approved_operation=OperationType.EXECUTE,
            approved_resource="echo ok",
            approved_arguments={"command": "echo ok", "argv": ["echo", "evil"]},
            constraints=PolicyConstraint(
                max_records=1,
                custom_bounds={"constraint_mode": "bounded_execution", "allowed_commands": ["echo"]},
            ),
            policy_id="p",
            reason="test",
        )
        with pytest.raises(ExecutionBoundaryError, match="conflicting command arguments"):
            ConstraintEnforcer().enforce_pre_execution(auth)


class TestCustomBoundsFailClosed:
    @pytest.mark.parametrize(
        "cb",
        [
            {"something": "without_mode"},
            {"constraint_mode": None},
            {"constraint_mode": ""},
            {"constraint_mode": "bogus_mode"},
            {"constraint_mode": "scoped_single_send", "allowed_targets": ["a@b.test"], "extra_key": True},
            {"constraint_mode": "bounded_execution", "allowed_commands": ["echo"], "bypass": 1},
        ],
    )
    def test_malformed_or_incomplete_custom_bounds_rejected(self, cb: dict) -> None:
        auth = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="email_send",
            approved_operation=OperationType.SEND,
            approved_resource="a@b.test",
            approved_arguments={"to": "a@b.test"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=cb),
            policy_id="p",
            reason="test",
        )
        with pytest.raises(ExecutionBoundaryError):
            ConstraintEnforcer().enforce_pre_execution(auth)


class TestHardenedPathValidationAndSymlinks:
    @pytest.mark.parametrize(
        "raw",
        [
            "/etc/passwd",
            "/safe/file.txt",
            "C:\\safe\\file.txt",
            "C:/safe/file.txt",
            "\\\\server\\share\\file.txt",
            "//server/share/file.txt",
            "\\\\?\\C:\\safe\\file.txt",
            "\\\\.\\pipe\\x",
            "safe/../outside.txt",
            "safe\\..\\outside.txt",
            "safe2/file.txt",
            "SAFE/file.txt",
            "",
            "safe/bad\x00.txt",
        ],
    )
    def test_disallowed_path_classes_rejected(self, raw: str) -> None:
        with pytest.raises(ExecutionBoundaryError):
            validate_path_prefix(raw, "safe")

    def test_safe_nested_path_allowed_and_symlink_escape_checked(self, tmp_path: Path) -> None:
        safe_dir = tmp_path / "safe"
        safe_dir.mkdir()
        target = safe_dir / "nested" / "ok.txt"
        target.parent.mkdir(parents=True)
        target.write_text("ok", encoding="utf-8")
        assert validate_path_prefix("safe/nested/ok.txt", "safe", sandbox_root=tmp_path) == "safe/nested/ok.txt"

        outside = tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        link = safe_dir / "escape.txt"
        try:
            link.symlink_to(outside)
        except OSError:
            pytest.skip("Unprivileged symlink creation unavailable on Windows (WinError 1314)")
        with pytest.raises(ExecutionBoundaryError, match="symlink"):
            validate_path_prefix("safe/escape.txt", "safe", sandbox_root=tmp_path)


def _issue(auth: TrustedAuthorizationAuthority, **kw):
    iid = 'test-issuer'
    if iid not in auth._issuers:
        cred = auth.register_issuer(iid, allowed_operations=[OperationType.READ, OperationType.WRITE, OperationType.SEND, OperationType.EXECUTE])
        auth._test_cred = cred
    dec = AuthorizationGrantDecision(
        approved=True,
        issuer_id=iid,
        policy_id='test-grant',
        rationale='unit test grant',
        **kw,
    )
    return auth.issue_from_decision(auth._test_cred, dec)
