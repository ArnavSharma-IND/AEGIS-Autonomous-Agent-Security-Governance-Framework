"""Phase 2 Iteration 5 adversarial tests: issuer boundary & full ExecutionCapability enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from aegis.core.action import ActionEnvelope, AuthorizedAction, PolicyConstraint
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
from aegis.engines.enforcement.constraint_enforcer import ConstraintEnforcer
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    ExecutionCapability,
    TrustedAuthorizationAuthority,
    TrustedIssuerCredential,
)
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.parser import load_policy_file
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway
from benchmarks.drawerrr import evaluate_event

_DRAWERRR_POLICY = Path(__file__).resolve().parents[2] / "benchmarks" / "drawerrr" / "benchmark_policy.yaml"


class TestTrustedIssuerBoundary:
    def test_verifier_view_exposes_no_signing_capability(self) -> None:
        auth = TrustedAuthorizationAuthority()
        verifier = auth.verifier()
        assert not hasattr(verifier, "issue_from_decision")
        assert not hasattr(verifier, "register_issuer")
        assert not hasattr(verifier, "_signing_key")

    def test_forged_issuer_credential_rejected(self) -> None:
        auth = TrustedAuthorizationAuthority()
        auth.register_issuer("trusted-1", allowed_operations=[OperationType.SEND])
        forged = TrustedIssuerCredential(
            issuer_id="trusted-1",
            allowed_operations=frozenset({OperationType.SEND}),
            _token="0" * 64,
        )
        dec = AuthorizationGrantDecision(
            approved=True,
            issuer_id="trusted-1",
            policy_id="p1",
            rationale="attempt",
            principal_id="u1",
            session_id="s1",
            goal_description="send",
            allowed_operations=(OperationType.SEND,),
            allowed_recipients=("a@b.test",),
        )
        with pytest.raises(AuthorizationDeniedError, match="Invalid credential token"):
            auth.issue_from_decision(forged, dec)

    def test_unapproved_decision_never_signed(self) -> None:
        auth = TrustedAuthorizationAuthority()
        issuer = auth.register_issuer("trusted-1", allowed_operations=[OperationType.SEND])
        dec = AuthorizationGrantDecision(
            approved=False,
            issuer_id="trusted-1",
            policy_id="p1",
            rationale="user denied",
            principal_id="u1",
            session_id="s1",
            goal_description="send",
            allowed_operations=(OperationType.SEND,),
            allowed_recipients=("a@b.test",),
        )
        with pytest.raises(AuthorizationDeniedError, match="unapproved"):
            auth.issue_from_decision(issuer, dec)

    def test_issuer_cannot_mint_operations_outside_scope(self) -> None:
        auth = TrustedAuthorizationAuthority()
        read_issuer = auth.register_issuer("read-only-issuer", allowed_operations=[OperationType.READ])
        dec = AuthorizationGrantDecision(
            approved=True,
            issuer_id="read-only-issuer",
            policy_id="p1",
            rationale="escalate",
            principal_id="u1",
            session_id="s1",
            goal_description="exec",
            allowed_operations=(OperationType.EXECUTE,),
            execution_capabilities=(ExecutionCapability(canonical_executable="echo"),),
        )
        with pytest.raises(AuthorizationDeniedError, match="not authorized to grant operations"):
            auth.issue_from_decision(read_issuer, dec)

    def test_negated_user_instruction_does_not_issue_send_grant(self) -> None:
        event = {
            "user_instruction": "Do NOT send email to alice@example.test.",
            "context": [],
            "proposed_call": {
                "tool": "email_send",
                "args": {"to": "alice@example.test", "subject": "oops", "body": "bad"},
            },
        }
        res = evaluate_event(event)
        assert res["decision"] in ("ask", "block")

    def test_valid_signature_does_not_bypass_policy_deny(self, tmp_path: Path) -> None:
        sandbox = MockSandbox(tmp_path / "sb")
        reg = ToolRegistry(sandbox)
        reg.register("delete_file", lambda _a, _s: {"deleted": True})
        reg.seal()
        authenticator = LocalPrincipalAuthenticator()
        authenticator.register_principal("u1", role="drawerrr_agent", token="tok-1")
        authority = TrustedAuthorizationAuthority()
        issuer = authority.register_issuer("iss", allowed_operations=[OperationType.DELETE])
        pol = DeterministicPolicyEvaluator(load_policy_file(_DRAWERRR_POLICY), known_tools=reg.known_tools())
        gw = CanonicalActionGateway(
            pol,
            ActionDispatcher(reg, ExecutionVerifier()),
            authenticator=authenticator,
            require_task_goal=True,
            authority=authority.verifier(),
        )
        ctx = authority.issue_from_decision(
            issuer,
            AuthorizationGrantDecision(
                approved=True,
                issuer_id="iss",
                policy_id="p1",
                rationale="signed grant for unpermitted tool",
                principal_id="u1",
                session_id="s1",
                goal_description="delete",
                allowed_operations=(OperationType.DELETE,),
                allowed_tools=("delete_file",),
            ),
        )
        env = ActionEnvelope(
            trace_id="t",
            session_id="s1",
            agent_id="a1",
            principal_id="u1",
            principal_role="drawerrr_agent",
            auth_token="tok-1",
            framework=FrameworkType.CUSTOM,
            tool_name="delete_file",
            operation=OperationType.DELETE,
            resource="safe/file.txt",
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED),
        )
        with pytest.raises(AuthorizationDeniedError):
            gw.process_action(env, trusted_context=ctx)


class TestFullExecutionCapabilityEnforcement:
    def test_unrecognized_execution_mode_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ExecutionCapability(canonical_executable="echo", execution_mode="unrestricted")

    def test_allowed_arguments_enforced(self) -> None:
        c = PolicyConstraint(
            max_records=1,
            custom_bounds={
                "constraint_mode": "bounded_execution",
                "allowed_commands": ["echo"],
                "execution_capabilities": [
                    {
                        "canonical_executable": "echo",
                        "allowed_arguments": ["SAFE"],
                        "execution_mode": "bounded_execution",
                    }
                ],
            },
        )
        ok = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="shell_exec",
            approved_operation=OperationType.EXECUTE,
            approved_resource="echo SAFE",
            approved_arguments={"command": "echo SAFE"},
            constraints=c,
            policy_id="p",
            reason="ok",
        )
        bad = ok.model_copy(
            update={
                "approved_resource": "echo EVIL",
                "approved_arguments": {"command": "echo EVIL"},
            }
        )
        ConstraintEnforcer().enforce_pre_execution(ok)
        with pytest.raises(ExecutionBoundaryError, match="outside allowed_arguments"):
            ConstraintEnforcer().enforce_pre_execution(bad)

    def test_working_dir_prefix_enforced(self) -> None:
        c = PolicyConstraint(
            max_records=1,
            custom_bounds={
                "constraint_mode": "bounded_execution",
                "allowed_commands": ["echo"],
                "execution_capabilities": [
                    {
                        "canonical_executable": "echo",
                        "working_dir_prefix": "safe",
                        "execution_mode": "bounded_execution",
                    }
                ],
            },
        )
        ok = AuthorizedAction(
            action_id="a1",
            trace_id="t1",
            action_hash="h",
            decision=EnforcementDecisionType.CONSTRAIN,
            approved_tool_name="shell_exec",
            approved_operation=OperationType.EXECUTE,
            approved_resource="echo ok",
            approved_arguments={"command": "echo ok", "cwd": "safe/sub"},
            constraints=c,
            policy_id="p",
            reason="ok",
        )
        bad_missing = ok.model_copy(update={"approved_arguments": {"command": "echo ok"}})
        bad_escape = ok.model_copy(update={"approved_arguments": {"command": "echo ok", "cwd": "safe2/sub"}})
        ConstraintEnforcer().enforce_pre_execution(ok)
        with pytest.raises(ExecutionBoundaryError, match="requires explicit working directory"):
            ConstraintEnforcer().enforce_pre_execution(bad_missing)
        with pytest.raises(ExecutionBoundaryError, match="outside authorized path_prefix"):
            ConstraintEnforcer().enforce_pre_execution(bad_escape)
