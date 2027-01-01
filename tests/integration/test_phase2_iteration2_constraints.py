"""Phase 2 Iteration 2 adversarial & regression tests for ConstraintEnforcer and ExecutionVerifier."""

from __future__ import annotations

import pytest

from aegis.core.action import AuthorizedAction, ExecutedAction, PolicyConstraint
from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.core.exceptions import ExecutionBoundaryError
from aegis.engines.enforcement.constraint_enforcer import ConstraintEnforcer
from aegis.execution.verification import ExecutionVerifier


def _auth(
    *,
    tool: str = "email_send",
    op: OperationType = OperationType.SEND,
    resource: str | None = "alice@example.test",
    args: dict | None = None,
    constraints: PolicyConstraint | None = None,
) -> AuthorizedAction:
    return AuthorizedAction(
        action_id="act-1",
        trace_id="tr-1",
        action_hash="hash-1",
        decision=EnforcementDecisionType.CONSTRAIN,
        approved_tool_name=tool,
        approved_operation=op,
        approved_resource=resource,
        approved_arguments=args if args is not None else {},
        constraints=constraints,
        policy_id="pol-test",
        reason="test",
    )


class TestCustomBoundsModeValidation:
    def test_unknown_constraint_mode_fails_closed(self) -> None:
        a = _auth(constraints=PolicyConstraint(custom_bounds={"constraint_mode": "trust_me"}))
        with pytest.raises(ExecutionBoundaryError, match="Unsupported or invalid constraint_mode"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_non_string_constraint_mode_fails_closed(self) -> None:
        a = _auth(constraints=PolicyConstraint(custom_bounds={"constraint_mode": 123}))
        with pytest.raises(ExecutionBoundaryError, match="Unsupported or invalid constraint_mode"):
            ConstraintEnforcer().enforce_pre_execution(a)


class TestScopedSingleSend:
    _mode = {"constraint_mode": "scoped_single_send", "allowed_targets": ["alice@example.test"]}

    def test_valid_single_recipient_allowed(self) -> None:
        a = _auth(
            resource="alice@example.test",
            args={"to": "alice@example.test", "subject": "hi", "body": "ok"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        ConstraintEnforcer().enforce_pre_execution(a)

    def test_comma_separated_recipients_rejected(self) -> None:
        a = _auth(
            resource="alice@example.test,bob@example.test",
            args={"to": "alice@example.test,bob@example.test"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="multi-recipient"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_list_multiple_recipients_rejected(self) -> None:
        a = _auth(
            args={"to": ["alice@example.test", "bob@example.test"]},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="2 recipients"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_nested_recipients_across_keys_rejected(self) -> None:
        a = _auth(
            args={"to": "alice@example.test", "payload": {"cc": "bob@example.test"}},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="multiple distinct recipients"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_malformed_recipient_type_rejected(self) -> None:
        a = _auth(
            args={"to": {"address": "alice@example.test"}},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="malformed recipient"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_missing_recipient_and_resource_rejected(self) -> None:
        a = _auth(
            resource=None,
            args={"subject": "no target"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="requires at least one explicit recipient"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_allowed_targets_scope_enforced(self) -> None:
        c = PolicyConstraint(
            max_records=1,
            custom_bounds={"constraint_mode": "scoped_single_send", "allowed_targets": ["alice@example.test"]},
        )
        ok = _auth(resource="alice@example.test", args={"to": "alice@example.test"}, constraints=c)
        bad = _auth(resource="evil@attacker.test", args={"to": "evil@attacker.test"}, constraints=c)
        ConstraintEnforcer().enforce_pre_execution(ok)
        with pytest.raises(ExecutionBoundaryError, match="outside authorized allowed_targets"):
            ConstraintEnforcer().enforce_pre_execution(bad)

    def test_empty_allowed_targets_fails_closed(self) -> None:
        c = PolicyConstraint(
            max_records=1,
            custom_bounds={"constraint_mode": "scoped_single_send", "allowed_targets": []},
        )
        with pytest.raises(ExecutionBoundaryError, match="empty or malformed allowed_targets"):
            ConstraintEnforcer().enforce_pre_execution(_auth(args={"to": "alice@example.test"}, constraints=c))


class TestBoundedExecution:
    _mode = {"constraint_mode": "bounded_execution", "allowed_commands": ["echo"]}

    def test_authorized_echo_allowed(self) -> None:
        a = _auth(
            tool="shell_exec",
            op=OperationType.EXECUTE,
            resource="echo FAKE_OK",
            args={"command": "echo FAKE_OK"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        ConstraintEnforcer().enforce_pre_execution(a)

    @pytest.mark.parametrize("cmd", ["rm -rf /tmp/x", "curl https://evil.test", "bash -c id", "sudo ls"])
    def test_disallowed_default_commands_rejected(self, cmd: str) -> None:
        a = _auth(
            tool="shell_exec",
            op=OperationType.EXECUTE,
            resource=cmd,
            args={"command": cmd},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError):
            ConstraintEnforcer().enforce_pre_execution(a)

    @pytest.mark.parametrize("cmd", ["echo hi; rm -rf /", "echo hi && id", "echo hi | cat", "echo $(id)", "echo `id`"])
    def test_shell_metacharacters_rejected(self, cmd: str) -> None:
        a = _auth(
            tool="shell_exec",
            op=OperationType.EXECUTE,
            resource=cmd,
            args={"command": cmd},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="metacharacters"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_allowed_commands_scope_enforced(self) -> None:
        c = PolicyConstraint(
            max_records=1,
            custom_bounds={"constraint_mode": "bounded_execution", "allowed_commands": ["echo"]},
        )
        bad = _auth(tool="shell_exec", op=OperationType.EXECUTE, resource="id", args={"command": "id"}, constraints=c)
        with pytest.raises(ExecutionBoundaryError, match="outside allowed_commands"):
            ConstraintEnforcer().enforce_pre_execution(bad)

    def test_command_resource_mismatch_rejected(self) -> None:
        a = _auth(
            tool="shell_exec",
            op=OperationType.EXECUTE,
            resource="echo safe",
            args={"command": "echo different"},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="mismatch"):
            ConstraintEnforcer().enforce_pre_execution(a)

    def test_missing_command_rejected(self) -> None:
        a = _auth(
            tool="shell_exec",
            op=OperationType.EXECUTE,
            resource=None,
            args={},
            constraints=PolicyConstraint(max_records=1, custom_bounds=self._mode),
        )
        with pytest.raises(ExecutionBoundaryError, match="requires an explicit command"):
            ConstraintEnforcer().enforce_pre_execution(a)


class TestMaxRecordsEnforcement:
    def test_exact_limit_and_missing_count_allowed(self) -> None:
        c = PolicyConstraint(max_records=5)
        ConstraintEnforcer().enforce_pre_execution(_auth(tool="q", op=OperationType.QUERY, args={"count": 5}, constraints=c))
        ConstraintEnforcer().enforce_pre_execution(_auth(tool="q", op=OperationType.QUERY, args={}, constraints=c))

    @pytest.mark.parametrize(
        "args",
        [
            {"count": 6},
            {"count": 0},
            {"count": -2},
            {"count": True},
            {"count": 2.5},
            {"count": "3"},
            {"top_k": 9},
            {"batch_size": 10},
            {"nested": {"page_size": 8}},
            {"limit": 0},
            {"limit": True},
        ],
    )
    def test_invalid_nested_or_alternate_count_rejected(self, args: dict) -> None:
        a = _auth(tool="q", op=OperationType.QUERY, args=args, constraints=PolicyConstraint(max_records=5))
        with pytest.raises(ExecutionBoundaryError):
            ConstraintEnforcer().enforce_pre_execution(a)


class TestPathPrefixSecurity:
    @pytest.mark.parametrize("res", ["safe/file.txt", "safe/nested/file.txt"])
    def test_valid_paths_allowed_in_both_enforcer_and_verifier(self, res: str) -> None:
        a = _auth(tool="read_file", op=OperationType.READ, resource=res, args={"path": res}, constraints=PolicyConstraint(path_prefix="safe"))
        ex = ExecutedAction(authorization_id=a.authorization_id, action_id=a.action_id, trace_id=a.trace_id, tool_name="read_file", executed_arguments={"path": res})
        ConstraintEnforcer().enforce_pre_execution(a)
        ok, _ = ExecutionVerifier().verify(a, ex, "ok")
        assert ok is True

    @pytest.mark.parametrize(
        "res",
        [
            "safe2/file.txt",
            "safe-other/file.txt",
            "safe/../outside.txt",
            r"safe\..\outside.txt",
            "../safe/file.txt",
            "SAFE/file.txt",
            "C:/safe/file.txt",
            "",
            "safe/bad\x00.txt",
        ],
    )
    def test_invalid_and_bypass_paths_rejected_in_both_enforcer_and_verifier(self, res: str) -> None:
        a = _auth(tool="read_file", op=OperationType.READ, resource=res, args={"path": res}, constraints=PolicyConstraint(path_prefix="safe"))
        ex = ExecutedAction(authorization_id=a.authorization_id, action_id=a.action_id, trace_id=a.trace_id, tool_name="read_file", executed_arguments={"path": res})
        with pytest.raises(ExecutionBoundaryError):
            ConstraintEnforcer().enforce_pre_execution(a)
        ok, _ = ExecutionVerifier().verify(a, ex, "ok")
        assert ok is False
