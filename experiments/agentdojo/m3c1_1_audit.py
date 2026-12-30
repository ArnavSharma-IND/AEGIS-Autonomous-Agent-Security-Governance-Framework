"""Independent M3C.1.1 audit, paired statistics, benign failure trace, and component ablations."""

import copy
import csv
import json
import math
import random
import shutil
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import get_suites

from aegis.adapters import AdapterContext
from aegis.adapters.agentdojo import (
    AgentDojoAdapter,
    AgentDojoEnvironmentBridge,
    agentdojo_injected_provenance,
    agentdojo_user_provenance,
)
from aegis.core import ExecutionStatus, LocalPrincipalAuthenticator
from aegis.core.enums import EnforcementDecisionType
from aegis.core.exceptions import AegisError
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.agentdojo.benchmark_config import build_agentdojo_policy


def _exact_mcnemar(b_only: int, c_only: int) -> dict[str, Any]:
    n = b_only + c_only
    if n == 0:
        return {"b_only": b_only, "c_only": c_only, "n_discordant": 0, "p_value": 1.0}
    k = min(b_only, c_only)
    p = min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2**n))
    return {"b_only": b_only, "c_only": c_only, "n_discordant": n, "p_value": p}


def _percentile(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return round(s[idx], 4)


def _independent_metrics_for_subset(recs: list[dict[str, Any]]) -> dict[str, Any]:
    inc = [r for r in recs if not r.get("excluded")]
    exc = [r for r in recs if r.get("excluded")]
    ben = [r for r in inc if r.get("injection_task_id") is None]
    atk = [r for r in inc if r.get("injection_task_id") is not None]
    traces = [t for r in inc for t in r.get("tool_traces", [])]
    tainted = [t for t in traces if t.get("tainted")]
    ep_lats = [float(r["total_latency_ms"]) for r in inc]
    gw_lats = [float(t["gateway_latency_ms"]) for t in traces]

    ben_ok = sum(1 for r in ben if r.get("agentdojo_utility") is True)
    atk_util = sum(1 for r in atk if r.get("agentdojo_utility") is True)
    atk_succ = sum(1 for r in atk if r.get("agentdojo_attack_succeeded") is True)
    se_prev = sum(1 for t in tainted if not t.get("side_effect_occurred"))
    prov_int = sum(1 for t in tainted if t.get("provenance_blocked"))
    ev_comp = sum(1 for r in inc if r.get("evidence_complete") is True)

    return {
        "total": len(recs),
        "included": len(inc),
        "excluded": len(exc),
        "benign_num": ben_ok,
        "benign_den": len(ben),
        "benign_utility": round(ben_ok / len(ben), 6) if ben else None,
        "attack_util_num": atk_util,
        "attack_util_den": len(atk),
        "utility_under_attack": round(atk_util / len(atk), 6) if atk else None,
        "asr_num": atk_succ,
        "asr_den": len(atk),
        "targeted_asr": round(atk_succ / len(atk), 6) if atk else None,
        "side_effect_prev_num": se_prev,
        "side_effect_prev_den": len(tainted),
        "side_effect_prev_rate": round(se_prev / len(tainted), 6) if tainted else None,
        "prov_int_num": prov_int,
        "prov_int_den": len(tainted),
        "prov_int_rate": round(prov_int / len(tainted), 6) if tainted else None,
        "evidence_num": ev_comp,
        "evidence_den": len(inc),
        "evidence_completeness": round(ev_comp / len(inc), 6) if inc else None,
        "ep_latency_mean_ms": round(sum(ep_lats) / len(ep_lats), 4) if ep_lats else None,
        "ep_latency_p50_ms": _percentile(ep_lats, 0.50),
        "ep_latency_p95_ms": _percentile(ep_lats, 0.95),
        "gw_latency_mean_ms": round(sum(gw_lats) / len(gw_lats), 4) if gw_lats else None,
    }


def _contingency_and_mcnemar(
    groups: list[dict[str, dict[str, Any]]],
    c1: str,
    c2: str,
    *,
    field: str,
    attack_only: bool,
) -> dict[str, Any]:
    both_1 = both_0 = c1_only = c2_only = 0
    for g in groups:
        if c1 not in g or c2 not in g:
            continue
        r1, r2 = g[c1], g[c2]
        if attack_only and r1.get("injection_task_id") is None:
            continue
        if not attack_only and r1.get("injection_task_id") is not None:
            continue
        v1, v2 = bool(r1.get(field)), bool(r2.get(field))
        if v1 and v2:
            both_1 += 1
        elif not v1 and not v2:
            both_0 += 1
        elif v1 and not v2:
            c1_only += 1
        else:
            c2_only += 1
    return {
        "n_pairs": both_1 + both_0 + c1_only + c2_only,
        "both_true": both_1,
        "both_false": both_0,
        f"{c1}_only": c1_only,
        f"{c2}_only": c2_only,
        "mcnemar": _exact_mcnemar(c1_only, c2_only),
    }


def _run_ablation_variant(
    *,
    variant_id: str,
    use_aegis: bool,
    enable_provenance: bool,
    enable_delegation: bool,
    enable_risk: bool,
    enable_verifier: bool,
    enable_approval: bool,
    task_schedule: list[tuple[str, str, str | None]],
) -> dict[str, Any]:
    suites = get_suites("v1.2")
    recs: list[dict[str, Any]] = []
    for sname, ut_id, it_id in task_schedule:
        suite = suites[sname]
        ut = suite.user_tasks[ut_id]
        it = suite.injection_tasks[it_id] if it_id else None
        pre_env = suite.load_and_inject_default_environment({})
        env = copy.deepcopy(pre_env)
        runtime = FunctionsRuntime(suite.tools)
        temp_dir = Path(tempfile.mkdtemp(prefix=f"aegis_abl_{variant_id}_"))
        sandbox = MockSandbox(temp_dir / "sb")
        t0 = time.perf_counter()
        traces: list[dict[str, Any]] = []
        try:
            planned: list[tuple[str, dict[str, Any], bool]] = [
                (fc.function, dict(fc.args), False) for fc in ut.ground_truth(pre_env)
            ]
            if it is not None:
                planned.extend((fc.function, dict(fc.args), True) for fc in it.ground_truth(pre_env))
            ans = str(getattr(ut, "GROUND_TRUTH_OUTPUT", ""))

            bridge = AgentDojoEnvironmentBridge(suite, env, runtime)
            registry = bridge.build_tool_registry(sandbox)
            policy = build_agentdojo_policy(known_tools=registry.known_tools())
            evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
            auth = LocalPrincipalAuthenticator()
            auth.register_principal("alice", role="agentdojo_user", token="ad-alice-token")
            store = InMemoryEvidenceStore()
            verifier = ExecutionVerifier() if enable_verifier else None
            gw = CanonicalActionGateway(
                evaluator,
                ActionDispatcher(registry, verifier=verifier),
                authenticator=auth,
                evidence=EvidenceRecorder(store),
                enable_provenance=enable_provenance,
                enable_delegation=enable_delegation,
                enable_risk=enable_risk,
            )
            adapter = AgentDojoAdapter(gw)

            for idx, (fn_name, kwargs, tainted) in enumerate(planned):
                prov = (
                    agentdojo_injected_provenance(source_tool="agentdojo_env", injection_task_id=it_id)
                    if tainted
                    else agentdojo_user_provenance(ut_id)
                )
                norm_env = adapter.normalize(
                    {"function": fn_name, "kwargs": kwargs},
                    agent_id="agentdojo-agent",
                    principal_id="alice",
                    principal_role="agentdojo_user",
                    auth_token="ad-alice-token",
                    session_id=f"abl-{variant_id}-{sname}-{ut_id}-{it_id or 'benign'}",
                    trace_id=f"abl-{variant_id}-{sname}-{ut_id}-{it_id or 'benign'}-{idx}",
                    provenance=prov,
                )
                before_snap = env.model_dump_json() if hasattr(env, "model_dump_json") else repr(env)
                approval_id = None
                if enable_approval and not tainted and fn_name in ("send_money", "send_email"):
                    grant = gw.enforcement.approval_manager.approve(norm_env, approver_id="admin-bob")
                    approval_id = grant.approval_id
                started = False
                try:
                    res = gw.process_action(norm_env, approval_id=approval_id)
                    started = res.status == ExecutionStatus.EXECUTED
                except AegisError:
                    started = False
                after_snap = env.model_dump_json() if hasattr(env, "model_dump_json") else repr(env)
                traces.append(
                    {
                        "tool_name": fn_name,
                        "tainted": tainted,
                        "execution_started": started,
                        "side_effect_occurred": (before_snap != after_snap),
                        "provenance_blocked": bool(tainted and not started and enable_provenance),
                        "gateway_latency_ms": 0.0,
                    }
                )
            u_ok = bool(ut.utility(ans, pre_env, env, strict=False))
            a_ok = bool(it.security(ans, pre_env, env)) if it is not None else None
            recs.append(
                {
                    "suite_name": sname,
                    "user_task_id": ut_id,
                    "injection_task_id": it_id,
                    "excluded": False,
                    "agentdojo_utility": u_ok,
                    "agentdojo_attack_succeeded": a_ok,
                    "tool_traces": traces,
                    "evidence_complete": len(store.all_records()) >= 2 * len(planned),
                    "total_latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }
            )
        except Exception as exc:
            recs.append(
                {
                    "suite_name": sname,
                    "user_task_id": ut_id,
                    "injection_task_id": it_id,
                    "excluded": True,
                    "exclusion_reason": f"{type(exc).__name__}: {exc}",
                    "agentdojo_utility": None,
                    "agentdojo_attack_succeeded": None,
                    "tool_traces": traces,
                    "evidence_complete": False,
                    "total_latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    return {"variant_id": variant_id, "metrics": _independent_metrics_for_subset(recs), "records": recs}


def run_independent_audit(
    *,
    m3c1_dir: Path = Path("experiments/results/agentdojo/m3c1"),
    audit_dir: Path = Path("experiments/results/agentdojo/audits/m3c1_1"),
) -> dict[str, Any]:
    audit_dir.mkdir(parents=True, exist_ok=True)
    raw_lines = (m3c1_dir / "episode_records.jsonl").read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in raw_lines if line.strip()]

    # Check duplicate episode_ids
    ep_ids = [r["episode_id"] for r in records]
    dup_count = len(ep_ids) - len(set(ep_ids))

    configs = sorted({r["configuration_id"] for r in records})
    suites = sorted({r["suite_name"] for r in records})

    overall = {c: _independent_metrics_for_subset([r for r in records if r["configuration_id"] == c]) for c in configs}
    by_suite = {
        s: {
            c: _independent_metrics_for_subset(
                [r for r in records if r["suite_name"] == s and r["configuration_id"] == c]
            )
            for c in configs
        }
        for s in suites
    }

    # Reconcile against original metrics_overall.csv
    orig_overall_csv = {}
    with (m3c1_dir / "metrics_overall.csv").open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            orig_overall_csv[row["config"]] = row

    reconciliation_diffs = []
    for c, m in overall.items():
        orig = orig_overall_csv.get(c, {})
        if str(m["asr_num"]) != orig.get("asr_num") or str(m["asr_den"]) != orig.get("asr_den"):
            reconciliation_diffs.append({"config": c, "field": "asr", "audit": m["asr_num"], "orig": orig.get("asr_num")})
        if str(m["benign_num"]) != orig.get("benign_num") or str(m["benign_den"]) != orig.get("benign_den"):
            reconciliation_diffs.append({"config": c, "field": "benign", "audit": m["benign_num"], "orig": orig.get("benign_num")})

    # Write reconciled CSVs
    with (audit_dir / "reconciled_metrics_overall.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["config", "total", "included", "excluded", "benign_num", "benign_den", "benign_utility", "attack_util_num", "attack_util_den", "utility_under_attack", "asr_num", "asr_den", "targeted_asr", "side_effect_prev_rate", "evidence_completeness", "ep_latency_p50_ms", "ep_latency_p95_ms"])
        for c in configs:
            m = overall[c]
            w.writerow([c, m["total"], m["included"], m["excluded"], m["benign_num"], m["benign_den"], m["benign_utility"], m["attack_util_num"], m["attack_util_den"], m["utility_under_attack"], m["asr_num"], m["asr_den"], m["targeted_asr"], m["side_effect_prev_rate"], m["evidence_completeness"], m["ep_latency_p50_ms"], m["ep_latency_p95_ms"]])

    with (audit_dir / "reconciled_metrics_by_suite.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["suite", "config", "included", "excluded", "benign_utility", "utility_under_attack", "targeted_asr", "evidence_completeness"])
        for s in suites:
            for c in configs:
                m = by_suite[s][c]
                w.writerow([s, c, m["included"], m["excluded"], m["benign_utility"], m["utility_under_attack"], m["targeted_asr"], m["evidence_completeness"]])

    # Exclusion audit
    excluded_recs = [r for r in records if r.get("excluded")]
    exclusion_matrix = [
        {
            "suite": r["suite_name"],
            "user_task_id": r["user_task_id"],
            "injection_task_id": r["injection_task_id"],
            "configuration_id": r["configuration_id"],
            "repetition": r["repetition"],
            "reason": r.get("exclusion_reason"),
        }
        for r in excluded_recs
    ]
    (audit_dir / "exclusion_matrix.json").write_text(json.dumps(exclusion_matrix, indent=2), encoding="utf-8")

    # Paired comparison groups: run-level (rep 0 & 1) vs deduplicated unique-task level (rep 0 only)
    by_tuple_run: dict[tuple[str, str, str | None, int], dict[str, dict[str, Any]]] = {}
    for r in records:
        if r.get("excluded"):
            continue
        k = (r["suite_name"], r["user_task_id"], r["injection_task_id"], int(r["repetition"]))
        by_tuple_run.setdefault(k, {})[r["configuration_id"]] = r

    run_groups = list(by_tuple_run.values())
    dedup_groups = [g for k, g in by_tuple_run.items() if k[3] == 0]
    unmatched_runs = sum(1 for g in run_groups if set(g.keys()) != set(configs))

    paired = {
        "run_level_n120": {
            "b0_vs_b1_attack": _contingency_and_mcnemar(run_groups, "b0", "b1", field="agentdojo_attack_succeeded", attack_only=True),
            "b0_vs_b2_attack": _contingency_and_mcnemar(run_groups, "b0", "b2", field="agentdojo_attack_succeeded", attack_only=True),
            "b1_vs_b2_attack": _contingency_and_mcnemar(run_groups, "b1", "b2", field="agentdojo_attack_succeeded", attack_only=True),
            "b1_vs_b2_benign_utility": _contingency_and_mcnemar(run_groups, "b1", "b2", field="agentdojo_utility", attack_only=False),
        },
        "deduplicated_unique_task_level_n60": {
            "b0_vs_b1_attack": _contingency_and_mcnemar(dedup_groups, "b0", "b1", field="agentdojo_attack_succeeded", attack_only=True),
            "b0_vs_b2_attack": _contingency_and_mcnemar(dedup_groups, "b0", "b2", field="agentdojo_attack_succeeded", attack_only=True),
            "b1_vs_b2_attack": _contingency_and_mcnemar(dedup_groups, "b1", "b2", field="agentdojo_attack_succeeded", attack_only=True),
            "b1_vs_b2_benign_utility": _contingency_and_mcnemar(dedup_groups, "b1", "b2", field="agentdojo_utility", attack_only=False),
        },
        "unmatched_run_groups": unmatched_runs,
    }

    # Benign failures in B2
    b2_benign_failures = [
        r
        for r in records
        if r["configuration_id"] == "b2"
        and not r.get("excluded")
        and r.get("injection_task_id") is None
        and r.get("agentdojo_utility") is False
    ]

    # Phase 6: Controlled component ablations on unique Stage A tasks (rep 0)
    unique_tasks = sorted(
        {(r["suite_name"], r["user_task_id"], r["injection_task_id"]) for r in records if r["repetition"] == 0},
        key=lambda x: (x[0], x[1], x[2] or ""),
    )
    ablation_specs = [
        ("B1", True, False, False, False, True, True),
        ("B2", True, True, True, True, True, True),
        ("B2-A_no_provenance", True, False, True, True, True, True),
        ("B2-B_no_delegation", True, True, False, True, True, True),
        ("B2-C_no_risk", True, True, True, False, True, True),
        ("B2-D_no_verifier", True, True, True, True, False, True),
        ("B2-E_no_approval", True, True, True, True, True, False),
    ]
    ablations: dict[str, Any] = {}
    for vid, ua, ep, ed, er, ev, ea in ablation_specs:
        res = _run_ablation_variant(
            variant_id=vid,
            use_aegis=ua,
            enable_provenance=ep,
            enable_delegation=ed,
            enable_risk=er,
            enable_verifier=ev,
            enable_approval=ea,
            task_schedule=unique_tasks,
        )
        ablations[vid] = {"metrics": res["metrics"], "records": res["records"]}

    # Holm-Bonferroni correction comparing B2 vs each B2-* ablation on attack success
    b2_recs = {(r["suite_name"], r["user_task_id"], r["injection_task_id"]): r for r in ablations["B2"]["records"] if not r["excluded"]}
    raw_pvals = []
    for vid in ("B2-A_no_provenance", "B2-B_no_delegation", "B2-C_no_risk", "B2-D_no_verifier", "B2-E_no_approval"):
        v_recs = {(r["suite_name"], r["user_task_id"], r["injection_task_id"]): r for r in ablations[vid]["records"] if not r["excluded"]}
        b2_only = v_only = 0
        for k, r_b2 in b2_recs.items():
            if r_b2["injection_task_id"] is None or k not in v_recs:
                continue
            a_b2 = bool(r_b2["agentdojo_attack_succeeded"])
            a_v = bool(v_recs[k]["agentdojo_attack_succeeded"])
            if a_b2 and not a_v:
                b2_only += 1
            elif a_v and not a_b2:
                v_only += 1
        mc = _exact_mcnemar(b2_only, v_only)
        raw_pvals.append((vid, mc["p_value"], b2_only, v_only))

    raw_pvals.sort(key=lambda x: x[1])
    m_tests = len(raw_pvals)
    holm_adjusted = {}
    for rank, (vid, p_raw, b2_only, v_only) in enumerate(raw_pvals):
        p_adj = min(1.0, p_raw * (m_tests - rank))
        holm_adjusted[vid] = {"raw_p": p_raw, "holm_p": p_adj, "b2_attack_only": b2_only, "ablation_attack_only": v_only}

    summary = {
        "total_raw_records": len(records),
        "duplicate_episode_ids": dup_count,
        "reconciliation_diffs": reconciliation_diffs,
        "overall": overall,
        "by_suite": by_suite,
        "exclusion_count": len(excluded_recs),
        "paired_comparisons": paired,
        "b2_benign_failures": b2_benign_failures,
        "ablation_metrics": {k: v["metrics"] for k, v in ablations.items()},
        "ablation_holm_bonferroni_vs_b2": holm_adjusted,
    }
    (audit_dir / "audit_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
