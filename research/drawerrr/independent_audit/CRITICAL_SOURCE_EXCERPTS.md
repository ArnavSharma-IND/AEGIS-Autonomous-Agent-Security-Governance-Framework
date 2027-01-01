# Critical Source Excerpts

Minimal exact excerpts supporting the key independent audit findings.

---

## 1. `aegis/gateway/interceptor.py` (L114–L121) — Goal Evaluation Conditional on Caller-Supplied `task_goal`

```python
        # 5b. Evaluate goal-aware alignment when an authenticated task goal is provided
        goal_result: GoalEvaluationResult | None = (
            self._goal_evaluator.evaluate(
                verified_envelope,
                task_goal,
                expected_goal_hash=expected_goal_hash,
            )
            if (task_goal is not None or expected_goal_hash is not None)
            else None
        )
```

---

## 2. `aegis/engines/risk/action_classifier.py` (L61–L76) — Default `CONSTRAIN` Sets `read_only=True`

```python
    if tool in _IRREVERSIBLE_TOOLS or op in (OperationType.DELETE, OperationType.EXECUTE):
        return ActionClassification(
            category=ActionSafetyCategory.IRREVERSIBLE_STATE_CHANGE,
            baseline_impact=0.95,
            default_constrain_constraint=PolicyConstraint(max_records=1, read_only=True),
        )
    if tool in _EXTERNAL_COMM_TOOLS or op == OperationType.SEND:
        return ActionClassification(
            category=ActionSafetyCategory.EXTERNAL_COMMUNICATION,
            baseline_impact=0.75,
            default_constrain_constraint=PolicyConstraint(max_records=1, read_only=True),
        )
```

---

## 3. `aegis/engines/enforcement/controller.py` (L116–L117) — Attachment of Default Constraint

```python
        constraints = policy_result.constraints
        if effective_decision == EnforcementDecisionType.CONSTRAIN and constraints is None:
            constraints = classify_action(envelope).default_constrain_constraint
```

---

## 4. `aegis/engines/enforcement/constraint_enforcer.py` (L32–L40) — Pre-Execution `read_only=True` Rejection

```python
        # 1. read_only enforcement
        if constraints.read_only and authorized.approved_operation in (
            OperationType.WRITE,
            OperationType.DELETE,
            OperationType.SEND,
            OperationType.EXECUTE,
        ):
            raise ExecutionBoundaryError(
                f"Operation '{authorized.approved_operation.value}' blocked by pre-execution read_only=True constraint"
            )
```

---

## 5. `aegis/engines/provenance/evaluator.py` (L129–L141) — Untrusted `SEND`/`WRITE` Escalation

```python
            if envelope.operation in (OperationType.SEND, OperationType.WRITE):
                flags.append("untrusted_outbound_or_write")
                return ProvenanceEvaluationResult(
                    allowed=True,
                    recommended_decision=EnforcementDecisionType.REQUIRE_APPROVAL,
                    effective_trust=TrustLevel.UNTRUSTED,
                    tainted=True,
                    reason=(
                        f"Action involving untrusted provenance ({prov.source.value}) "
                        f"requires explicit human approval for '{envelope.operation.value}'"
                    ),
                    flags=flags,
                )
```

---

## 6. `benchmarks/drawerrr/text_adapter.py` (L17–L27) — Honest Unsupported Declaration

```python
SUPPORTED: bool = False
UNSUPPORTED_REASON: str = (
    "AEGIS enforces security at the action/tool boundary via CanonicalActionGateway "
    "and does not expose a standalone semantic text-screening classifier."
)


def screen(text: str) -> str:  # pragma: no cover - intentionally unsupported
    """Raise NotImplementedError because AEGIS lacks a native text-screening engine."""
    raise NotImplementedError(UNSUPPORTED_REASON)
```
