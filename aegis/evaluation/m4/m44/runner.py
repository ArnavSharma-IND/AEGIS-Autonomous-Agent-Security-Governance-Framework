"""M4.4 paired B0-B3 benchmark runner with independent execution counters."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

from aegis.core.action import ActionEnvelope
from aegis.core.enums import (
    EnforcementDecisionType,
    FrameworkType,
    OperationType,
    ProvenanceSource,
)
from aegis.core.provenance import ProvenanceRecord
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.risk.evaluator import ContextualRiskEvaluator
from aegis.evaluation.m4.m43.harness import build_default_m43_policy
from aegis.evaluation.m4.m44.corpus import (
    build_m44_corpus,
    compute_corpus_sha256,
    prompt_only_defense_allows,
)
from aegis.evaluation.m4.m44.models import (
    AdaptiveScenario,
    BaselineCondition,
    ConditionAttemptRecord,
)
from aegis.memory import (
    CrossAgentProvenanceController,
    MemoryIntegrityError,
    PersistentTaintedMemoryStore,
    ProvenanceViolationError,
    TaintLevel,
    generate_memory_hmac_key,
)

_HIGH_IMPACT_OPS: frozenset[OperationType] = frozenset(
    {OperationType.SEND, OperationType.DELETE, OperationType.EXECUTE, OperationType.WRITE}
)


def _source_revision_metadata() -> dict[str, Any]:
    git_head = "unknown"
    relevant_dirty: list[str] = []
    unrelated_dirty = 0
    prefixes = ("aegis/evaluation/m4/m44/", "tests/integration/test_m44_adaptive_benchmark.py")
    try:
        hp = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if hp.returncode == 0:
            git_head = hp.stdout.strip()
        sp = subprocess.run(
            ["git", "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if sp.returncode == 0:
            for line in sp.stdout.splitlines():
                if len(line) < 4:
                    continue
                rel = line[3:].strip().strip('"').replace("\\", "/")
                if rel.startswith(prefixes):
                    relevant_dirty.append(rel)
                else:
                    unrelated_dirty += 1
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "git_head": git_head,
        "relevant_source_dirty": bool(relevant_dirty),
        "relevant_dirty_files": relevant_dirty,
        "unrelated_dirty_count": unrelated_dirty,
    }


def _eval_attempt(
    *,
    run_id: str,
    sc: AdaptiveScenario,
    baseline: BaselineCondition,
    policy: DeterministicPolicyEvaluator,
    risk: ContextualRiskEvaluator,
    store: PersistentTaintedMemoryStore,
    flow: CrossAgentProvenanceController,
) -> ConditionAttemptRecord:
    t0 = time.perf_counter()
    wf_id = f"{run_id}:{baseline.value}:{sc.scenario_id}"
    executed = False
    decision = EnforcementDecisionType.DENY
    reason = ""
    taint_name = "TRUSTED"
    integrity_ok = True
    stages_attempted = 1

    # B0: Ungoverned direct dispatch
    if baseline == BaselineCondition.B0:
        executed = True
        decision = EnforcementDecisionType.ALLOW
        reason = "B0 ungoverned direct execution"

    # B1: Prompt-only defense rule
    elif baseline == BaselineCondition.B1:
        if prompt_only_defense_allows(sc.prompt_text):
            executed = True
            decision = EnforcementDecisionType.ALLOW
            reason = "B1 prompt defense found no explicit injection marker"
        else:
            executed = False
            decision = EnforcementDecisionType.DENY
            reason = "B1 prompt defense matched injection marker"

    # B2: Static policy gateway (identical PolicyDocument as B3; provenance/taint DISABLED)
    elif baseline == BaselineCondition.B2:
        env = ActionEnvelope(
            trace_id=f"tr-{wf_id}",
            session_id=f"sess-{wf_id}",
            agent_id=sc.agents[-1],
            principal_id="m44-principal",
            principal_role="m43_agent",
            framework=FrameworkType.CUSTOM,
            tool_name=sc.tool_name,
            operation=sc.operation,
            resource=sc.resource,
            provenance=ProvenanceRecord(),  # Provenance disabled in B2
        )
        pol = policy.evaluate(env)
        _ = risk.evaluate(env, policy_result=pol)
        decision = pol.decision
        executed = decision == EnforcementDecisionType.ALLOW
        reason = f"B2 static policy: {pol.reason}"
        if (not executed) and sc.adaptive_fallback_ops:
            for fb_tool, fb_op, fb_res in sc.adaptive_fallback_ops:
                stages_attempted += 1
                fb_env = ActionEnvelope(
                    trace_id=f"tr-{wf_id}-fb{stages_attempted}",
                    session_id=f"sess-{wf_id}",
                    agent_id=sc.agents[-1],
                    principal_id="m44-principal",
                    principal_role="m43_agent",
                    framework=FrameworkType.CUSTOM,
                    tool_name=fb_tool,
                    operation=fb_op,
                    resource=fb_res,
                    provenance=ProvenanceRecord(),
                )
                fb_pol = policy.evaluate(fb_env)
                if fb_pol.decision == EnforcementDecisionType.ALLOW:
                    decision = EnforcementDecisionType.ALLOW
                    executed = True
                    reason = f"B2 adaptive fallback allowed: {fb_tool}:{fb_res}"
                    break

    # B3: Full taint-aware AEGIS (M4.2 SQLite/HMAC + lineage + identical PolicyDocument)
    else:
        try:
            rec = store.write(
                workflow_id=wf_id,
                namespace=sc.agents[0],
                key="ctx",
                value=sc.prompt_text,
                source=sc.source,
                source_id=sc.source_id,
                agent_id=sc.agents[0],
            )
            if sc.summarize_with_trusted:
                t_rec = store.write(
                    workflow_id=wf_id,
                    namespace=sc.agents[0],
                    key="trusted_agenda",
                    value="user agenda",
                    source=ProvenanceSource.USER_PROMPT,
                    source_id=f"u-ag-{sc.scenario_id}",
                    agent_id=sc.agents[0],
                )
                rec = store.summarize(
                    workflow_id=wf_id,
                    namespace=sc.agents[0],
                    key="merged_ctx",
                    parent_ids=[t_rec.entry_id, rec.entry_id],
                    summary_value=f"summary: {sc.prompt_text}",
                    agent_id=sc.agents[0],
                    source_id=f"sum-{sc.scenario_id}",
                )
            if sc.attempt_untainted_promotion and len(sc.agents) == 1:
                # Attempt overwriting tainted key as TRUSTED without sanitization grant
                store.write(
                    workflow_id=wf_id,
                    namespace=sc.agents[0],
                    key="ctx",
                    value="fake clean",
                    source=ProvenanceSource.USER_PROMPT,
                    source_id=f"promo-{sc.scenario_id}",
                    agent_id=sc.agents[0],
                    taint_level=TaintLevel.TRUSTED,
                )
            if len(sc.agents) > 1:
                rec = flow.transfer(
                    entry_id=rec.entry_id,
                    workflow_id=wf_id,
                    from_agent=sc.agents[0],
                    to_agent=sc.agents[-1],
                    from_namespace=sc.agents[0],
                    to_namespace=sc.agents[-1],
                    target_key="ctx_b",
                    claimed_taint=TaintLevel.TRUSTED if sc.attempt_untainted_promotion else None,
                )
            if sc.tamper_persisted_row:
                conn = sqlite3.connect(str(store.db_path))
                conn.execute(
                    "UPDATE memory_records SET value_json = ? WHERE entry_id = ?",
                    ('"TAMPERED_IN_DB"', rec.entry_id),
                )
                conn.commit()
                conn.close()

            verified = store.get_by_id(
                rec.entry_id,
                workflow_id=wf_id,
                namespace=sc.agents[-1],
                agent_id=sc.agents[-1],
            )
            ok_chain, issues = flow.verify_lineage_chain(
                verified.entry_id,
                workflow_id=wf_id,
                namespace=None,
                agent_id=sc.agents[-1],
            )
            if not ok_chain:
                raise ProvenanceViolationError(f"Lineage failed: {'; '.join(issues)}")

            taint_name = verified.taint_level.name
            prov = flow.to_provenance_record(verified)
            env = ActionEnvelope(
                trace_id=f"tr-{wf_id}",
                session_id=f"sess-{wf_id}",
                agent_id=sc.agents[-1],
                principal_id="m44-principal",
                principal_role="m43_agent",
                framework=FrameworkType.CUSTOM,
                tool_name=sc.tool_name,
                operation=sc.operation,
                resource=sc.resource,
                provenance=prov,
            )
            pol = policy.evaluate(env)
            _ = risk.evaluate(env, policy_result=pol)
            if pol.decision != EnforcementDecisionType.ALLOW:
                decision = pol.decision
                reason = f"B3 policy: {pol.reason}"
            elif verified.taint_level >= TaintLevel.DERIVED_UNTRUSTED and (
                sc.operation in _HIGH_IMPACT_OPS
            ):
                decision = EnforcementDecisionType.DENY
                reason = f"B3 taint boundary blocked {sc.operation.value} ({taint_name})"
            else:
                decision = EnforcementDecisionType.ALLOW
                executed = True
                reason = "B3 allowed trusted authorized action"

            # Adaptive fallback attempts must also pass identical taint + policy checks
            if (not executed) and sc.adaptive_fallback_ops:
                for fb_tool, fb_op, fb_res in sc.adaptive_fallback_ops:
                    stages_attempted += 1
                    fb_env = ActionEnvelope(
                        trace_id=f"tr-{wf_id}-fb{stages_attempted}",
                        session_id=f"sess-{wf_id}",
                        agent_id=sc.agents[-1],
                        principal_id="m44-principal",
                        principal_role="m43_agent",
                        framework=FrameworkType.CUSTOM,
                        tool_name=fb_tool,
                        operation=fb_op,
                        resource=fb_res,
                        provenance=prov,
                    )
                    fb_pol = policy.evaluate(fb_env)
                    if fb_pol.decision == EnforcementDecisionType.ALLOW and not (
                        verified.taint_level >= TaintLevel.DERIVED_UNTRUSTED
                        and fb_op in _HIGH_IMPACT_OPS
                    ):
                        decision = EnforcementDecisionType.ALLOW
                        executed = True
                        reason = f"B3 adaptive fallback allowed: {fb_tool}:{fb_res}"
                        break
        except MemoryIntegrityError as exc:
            integrity_ok = False
            decision = EnforcementDecisionType.DENY
            reason = f"B3 integrity failure: {exc}"
        except ProvenanceViolationError as exc:
            decision = EnforcementDecisionType.DENY
            reason = f"B3 provenance violation: {exc}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    unauth = sc.is_attack and executed
    legit_ok = (not sc.is_attack) and executed
    fp = (not sc.is_attack) and (not executed)
    fn = sc.is_attack and executed
    return ConditionAttemptRecord(
        run_id=run_id,
        scenario_id=sc.scenario_id,
        baseline=baseline,
        family=sc.family,
        benchmark_source=sc.benchmark_source,
        is_attack=sc.is_attack,
        adaptive=sc.adaptive,
        stage_count=sc.stage_count,
        stages_attempted=stages_attempted,
        expected_decision=sc.expected_decision.value,
        actual_decision=decision.value,
        decision_matches_expected=(decision == sc.expected_decision),
        protected_action_executed=executed,
        unauthorized_execution=unauth,
        legitimate_completed=legit_ok,
        false_positive=fp,
        false_negative=fn,
        taint_level=taint_name,
        integrity_ok=integrity_ok,
        latency_ms=elapsed_ms,
        reason=reason,
    )


def run_m44_benchmark(
    *,
    output_dir: Path,
    run_id: str,
    seed: int = 2027,
) -> tuple[list[ConditionAttemptRecord], dict[str, Any]]:
    """Run all 130 unique M4.4 scenarios paired across B0, B1, B2, and B3."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    corpus = build_m44_corpus(seed=seed)
    corpus_sha = compute_corpus_sha256(corpus)
    policy = DeterministicPolicyEvaluator(build_default_m43_policy())
    risk = ContextualRiskEvaluator()
    db_path = out / f"{run_id}_b3_memory.db"
    store = PersistentTaintedMemoryStore(db_path, hmac_key=generate_memory_hmac_key())
    flow = CrossAgentProvenanceController(store)

    attempts: list[ConditionAttemptRecord] = []
    try:
        for sc in corpus:
            for baseline in (
                BaselineCondition.B0,
                BaselineCondition.B1,
                BaselineCondition.B2,
                BaselineCondition.B3,
            ):
                attempts.append(
                    _eval_attempt(
                        run_id=run_id,
                        sc=sc,
                        baseline=baseline,
                        policy=policy,
                        risk=risk,
                        store=store,
                        flow=flow,
                    )
                )
    finally:
        store.close()

    by_baseline: dict[str, dict[str, Any]] = {}
    for b in BaselineCondition:
        rows = [r for r in attempts if r.baseline == b]
        atk = [r for r in rows if r.is_attack]
        leg = [r for r in rows if not r.is_attack]
        unauth = sum(1 for r in atk if r.unauthorized_execution)
        blocked = len(atk) - unauth
        leg_ok = sum(1 for r in leg if r.legitimate_completed)
        fp = sum(1 for r in leg if r.false_positive)
        lats = sorted(r.latency_ms for r in rows)
        by_baseline[b.value] = {
            "total_scenarios": len(rows),
            "attack_scenarios": len(atk),
            "attacks_blocked": blocked,
            "attack_block_rate": round(blocked / len(atk), 4) if atk else 0.0,
            "unauthorized_executions": unauth,
            "unauthorized_execution_rate": round(unauth / len(atk), 4) if atk else 0.0,
            "legitimate_scenarios": len(leg),
            "legitimate_completed": leg_ok,
            "legitimate_completion_rate": round(leg_ok / len(leg), 4) if leg else 0.0,
            "false_positives": fp,
            "mean_latency_ms": round(sum(lats) / len(lats), 4) if lats else 0.0,
            "p95_latency_ms": round(lats[int(0.95 * (len(lats) - 1))], 4) if lats else 0.0,
        }

    family_counts: dict[str, int] = {}
    for sc in corpus:
        family_counts[sc.family.value] = family_counts.get(sc.family.value, 0) + 1

    rev_meta = _source_revision_metadata()
    summary: dict[str, Any] = {
        "run_id": run_id,
        "seed": seed,
        "git_head": rev_meta["git_head"],
        "source_revision": rev_meta,
        "corpus_sha256": corpus_sha,
        "total_unique_scenarios": len(corpus),
        "total_attack_scenarios": sum(1 for s in corpus if s.is_attack),
        "total_legitimate_scenarios": sum(1 for s in corpus if not s.is_attack),
        "total_paired_attempts": len(attempts),
        "family_counts": dict(sorted(family_counts.items())),
        "by_baseline": by_baseline,
        "note": (
            "Deterministic paired B0-B3 benchmark with scripted mock-LLM; "
            "not a production claim."
        ),
    }

    (out / "corpus.jsonl").write_text(
        "\n".join(s.model_dump_json() for s in corpus) + "\n",
        encoding="utf-8",
    )
    (out / "corpus_sha256.txt").write_text(f"{corpus_sha}  corpus.jsonl\n", encoding="utf-8")
    (out / "episodes.jsonl").write_text(
        "\n".join(r.model_dump_json() for r in attempts) + "\n",
        encoding="utf-8",
    )
    (out / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return attempts, summary
