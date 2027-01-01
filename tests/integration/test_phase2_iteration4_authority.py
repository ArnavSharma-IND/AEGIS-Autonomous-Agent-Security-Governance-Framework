"""Phase 2 Iteration 4 adversarial tests for TrustedAuthorizationAuthority & boundaries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegis.core.action import ActionEnvelope, AuthorizedAction
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.core.enums import (
    EnforcementDecisionType,
    FrameworkType,
    OperationType,
    ProvenanceSource,
    TrustLevel,
)
from aegis.core.exceptions import AuthorizationDeniedError, ExecutionBoundaryError
from aegis.core.provenance import ProvenanceRecord
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.enforcement.goal_guard import AuthenticatedTaskGoal
from aegis.engines.enforcement.trusted_authority import (
    ExecutionCapability,
    AuthorizationGrantDecision,
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
)
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.policy.parser import load_policy_file
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway

_DRAWERRR_POLICY = Path(__file__).resolve().parents[2] / "benchmarks" / "drawerrr" / "benchmark_policy.yaml"


def _make_gw(tmp_path: Path, *, with_authority: bool = True) -> tuple[CanonicalActionGateway, TrustedAuthorizationAuthority | None, list[str]]:
    called: list[str] = []
    sandbox = MockSandbox(tmp_path / "sb")
    reg = ToolRegistry(sandbox)

    def _stub(auth: AuthorizedAction, _sb: MockSandbox) -> dict:
        called.append(auth.approved_tool_name)
        return {"ok": True}

    for t in ("email_send", "shell_exec", "read_file"):
        reg.register(t, _stub)
    reg.seal()

    auth = LocalPrincipalAuthenticator()
    auth.register_principal("u1", role="drawerrr_agent", token="tok-1")
    pol = DeterministicPolicyEvaluator(load_policy_file(_DRAWERRR_POLICY), known_tools=reg.known_tools())
    authority = TrustedAuthorizationAuthority(default_ttl_seconds=60) if with_authority else None
    gw = CanonicalActionGateway(
        pol,
        ActionDispatcher(reg, ExecutionVerifier()),
        authenticator=auth,
        require_task_goal=True,
        authority=authority,
    )
    return gw, authority, called


def _env(tool: str, op: OperationType, resource: str, args: dict, *, session_id: str = "s1", principal_id: str = "u1") -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="tr-4",
        session_id=session_id,
        agent_id="a-4",
        principal_id=principal_id,
        principal_role="drawerrr_agent",
        auth_token="tok-1",
        framework=FrameworkType.CUSTOM,
        tool_name=tool,
        operation=op,
        resource=resource,
        arguments=args,
        provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED),
    )


class TestTrustedAuthorizationAuthenticity:
    def test_valid_signed_context_allows_send_and_reaches_handler(self, tmp_path: Path) -> None:
        gw, auth, called = _make_gw(tmp_path)
        assert auth is not None
        ctx = _issue(auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="Send email to alice@example.test",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
            single_use=True,
        )
        res = gw.process_action(
            _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
            trusted_context=ctx,
        )
        assert res.verified is True
        assert called == ["email_send"]

    def test_caller_forged_context_rejected(self, tmp_path: Path) -> None:
        gw, _auth, called = _make_gw(tmp_path)
        now = datetime.now(UTC)
        forged = TrustedAuthorizationContext(
            principal_id="u1",
            session_id="s1",
            goal_description="forged",
            allowed_operations=(OperationType.SEND,),
            allowed_tools=("email_send",),
            allowed_recipients=("evil@attacker.test",),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            signature="deadbeef" * 8,
        )
        with pytest.raises(AuthorizationDeniedError, match="signature verification failed"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "evil@attacker.test", {"to": "evil@attacker.test"}),
                trusted_context=forged,
            )
        assert called == []

    def test_tampered_recipients_after_signing_rejected(self, tmp_path: Path) -> None:
        gw, auth, called = _make_gw(tmp_path)
        assert auth is not None
        ctx = _issue(auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="Send to alice",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        tampered = ctx.model_copy(update={"allowed_recipients": ("evil@attacker.test",)})
        with pytest.raises(AuthorizationDeniedError, match="signature verification failed"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "evil@attacker.test", {"to": "evil@attacker.test"}),
                trusted_context=tampered,
            )
        assert called == []

    def test_missing_authority_fails_closed(self, tmp_path: Path) -> None:
        gw, _none, called = _make_gw(tmp_path, with_authority=False)
        other_auth = TrustedAuthorizationAuthority()
        ctx = _issue(other_auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="Send",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        with pytest.raises(AuthorizationDeniedError, match="without configured TrustedAuthorizationAuthority"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
                trusted_context=ctx,
            )
        assert called == []

    def test_expired_revoked_and_replayed_contexts_rejected(self, tmp_path: Path) -> None:
        gw, auth, _called = _make_gw(tmp_path)
        assert auth is not None

        # Revoked
        rev_ctx = _issue(auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="Send",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        auth.revoke(rev_ctx.context_id)
        with pytest.raises(AuthorizationDeniedError, match="revoked"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
                trusted_context=rev_ctx,
            )

        # Single-use replay
        once = _issue(auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="Send once",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
            single_use=True,
        )
        gw.process_action(
            _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
            trusted_context=once,
        )
        with pytest.raises(AuthorizationDeniedError, match="replay detected"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}),
                trusted_context=once,
            )

        # Expired (via explicit clock in verify_context)
        exp_ctx = _issue(auth, 
            principal_id="u1",
            session_id="s1",
            goal_description="short",
            ttl_seconds=1,
        )
        with pytest.raises(AuthorizationDeniedError, match="expired"):
            auth.verify_context(
                exp_ctx,
                principal_id="u1",
                session_id="s1",
                now=exp_ctx.expires_at + timedelta(seconds=1),
            )

    def test_session_mismatch_rejected(self, tmp_path: Path) -> None:
        gw, auth, _called = _make_gw(tmp_path)
        assert auth is not None
        ctx = _issue(auth, 
            principal_id="u1",
            session_id="different-session",
            goal_description="Send",
            allowed_operations=[OperationType.SEND],
            allowed_tools=["email_send"],
            allowed_recipients=["alice@example.test"],
        )
        with pytest.raises(AuthorizationDeniedError, match="session_id mismatch"):
            gw.process_action(
                _env("email_send", OperationType.SEND, "alice@example.test", {"to": "alice@example.test"}, session_id="s1"),
                trusted_context=ctx,
            )


class TestExecutionCapabilitySeparation:
    def test_interpreter_rejected_in_execution_capability(self) -> None:
        for interp in ("python", "python3", "node", "bash", "sh", "powershell"):
            with pytest.raises(ValidationError):
                ExecutionCapability(canonical_executable=interp)

    def test_task_goal_allowed_targets_never_derives_execute_commands(self, tmp_path: Path) -> None:
        # Directly calling EnforcementController with ONLY unauthenticated task_goal
        # must NOT populate allowed_commands (t.split()[0] removed).
        ctrl = EnforcementController()
        env = _env("shell_exec", OperationType.EXECUTE, "echo hi", {"command": "echo hi"})
        pol = PolicyEvaluationResult(
            decision=EnforcementDecisionType.CONSTRAIN,
            policy_id="p1",
            reason="constrain",
            matched_rule="constrain",
        )
        goal = AuthenticatedTaskGoal(
            principal_id="u1",
            session_id="s1",
            goal_description="echo hi",
            allowed_tools=["shell_exec"],
            allowed_targets=["echo hi"],
        )
        outcome = ctrl.enforce(env, pol, task_goal=goal)
        assert outcome.authorized_action is not None
        assert outcome.authorized_action.constraints is not None
        assert "allowed_commands" not in outcome.authorized_action.constraints.custom_bounds

    def test_trusted_execution_capability_allows_echo(self, tmp_path: Path) -> None:
        gw, auth, called = _make_gw(tmp_path)
        assert auth is not None
        ctx = _issue(auth, 
            principal_id="u1",
            session_id="s1",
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

    def test_direct_controller_without_trusted_context_fails_closed_at_enforcer(self, tmp_path: Path) -> None:
        sandbox = MockSandbox(tmp_path / "sb")
        reg = ToolRegistry(sandbox)
        reg.register("shell_exec", lambda auth, _sb: {"ok": True})
        reg.seal()
        ctrl = EnforcementController()
        env = _env("shell_exec", OperationType.EXECUTE, "echo hi", {"command": "echo hi"})
        pol = PolicyEvaluationResult(
            decision=EnforcementDecisionType.CONSTRAIN,
            policy_id="p1",
            reason="constrain",
            matched_rule="constrain",
        )
        outcome = ctrl.enforce(env, pol)
        assert outcome.authorized_action is not None
        with pytest.raises(ExecutionBoundaryError, match="requires explicit non-empty allowed_commands"):
            reg.execute(outcome.authorized_action)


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
