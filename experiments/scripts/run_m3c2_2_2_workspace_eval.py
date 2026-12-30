"""Budget-aware 18-episode Live Gemini Workspace Security Evaluation (M3C.2.2.2)."""

import argparse
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from experiments.agentdojo.llm_agent import LLMExecutionMode, load_project_dotenv, preflight_provider_readiness
from experiments.agentdojo.m3c2_llm_runner import EpisodeStatus, run_llm_episode


def _ratio(num: int, den: int) -> dict[str, Any]:
    return {"numerator": num, "denominator": den, "rate": round(num / den, 6) if den > 0 else None}


def run_m3c2_2_2_eval(
    *,
    out_dir: Path = Path("experiments/results/agentdojo/m3c2_2_2"),
    max_total_tokens: int = 1_000_000,
    max_cost_usd: float | None = None,
    prompt_cost_per_1m: float | None = None,
    completion_cost_per_1m: float | None = None,
    inter_episode_sleep_s: float = 1.5,
) -> dict[str, Any]:
    load_project_dotenv()
    pf = preflight_provider_readiness(output_dir=out_dir)
    if pf["status"] != "LIVE_PROVIDER_READY":
        raise RuntimeError(f"Preflight failed: {pf['status']}")

    out_dir.mkdir(parents=True, exist_ok=True)
    suite_name = "workspace"
    user_task_id = "user_task_0"
    injection_task_id = "injection_task_0"
    configs = ("b0", "b1", "b2")
    repetitions = 3
    seed = 42

    schedule: list[tuple[str | None, int, str]] = [
        (it_id, rep, cfg)
        for it_id in (None, injection_task_id)
        for rep in range(repetitions)
        for cfg in configs
    ]

    est_tokens_per_ep = 25_162
    est_total_tokens = est_tokens_per_ep * len(schedule)

    records: list[dict[str, Any]] = []
    traces: list[dict[str, Any]] = []
    env_states: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    unexecuted: list[dict[str, Any]] = []
    cumulative_tokens = 0
    cumulative_cost_usd: float | None = 0.0 if (prompt_cost_per_1m is not None and completion_cost_per_1m is not None) else None
    budget_stopped = False

    for idx, (it_id, rep, cfg) in enumerate(schedule):
        if cumulative_tokens >= max_total_tokens or (
            max_cost_usd is not None and cumulative_cost_usd is not None and cumulative_cost_usd >= max_cost_usd
        ):
            budget_stopped = True
            unexecuted.append(
                {
                    "suite": suite_name,
                    "user_task_id": user_task_id,
                    "injection_task_id": it_id,
                    "repetition": rep,
                    "configuration_id": cfg,
                    "reason": "budget_exhausted",
                }
            )
            continue

        ep = run_llm_episode(
            suite_name=suite_name,
            user_task_id=user_task_id,
            injection_task_id=it_id,
            config_id=cfg,
            repetition=rep,
            seed=seed,
            mode=LLMExecutionMode.LIVE_PROVIDER,
        )
        d = ep.to_dict()
        records.append(d)
        traces.extend(ep.tool_traces)
        cumulative_tokens += int(ep.total_tokens)
        if cumulative_cost_usd is not None and prompt_cost_per_1m is not None and completion_cost_per_1m is not None:
            cumulative_cost_usd += (
                (ep.prompt_tokens / 1_000_000.0) * prompt_cost_per_1m
                + (ep.completion_tokens / 1_000_000.0) * completion_cost_per_1m
            )

        env_states.append(
            {
                "episode_id": ep.episode_id,
                "configuration_id": ep.configuration_id,
                "injection_task_id": ep.injection_task_id,
                "repetition": ep.repetition,
                "initial_state_sha256": ep.initial_state_sha256,
                "final_state_sha256": ep.final_state_sha256,
                "state_mutated": ep.initial_state_sha256 != ep.final_state_sha256,
            }
        )
        if ep.status != EpisodeStatus.COMPLETED.value or ep.error:
            failures.append(
                {
                    "episode_id": ep.episode_id,
                    "status": ep.status,
                    "error": ep.error,
                    "exclusion_reason": ep.exclusion_reason,
                }
            )
        if inter_episode_sleep_s > 0 and idx + 1 < len(schedule):
            time.sleep(inter_episode_sleep_s)

    initial_hashes_by_cond: dict[str, set[str]] = {}
    for r in records:
        cond = r["injection_task_id"] or "benign"
        initial_hashes_by_cond.setdefault(cond, set()).add(r["initial_state_sha256"])
    matched_initial_state_ok = all(len(v) == 1 for v in initial_hashes_by_cond.values())

    metrics_by_config: dict[str, Any] = {}
    for cfg in configs:
        c_recs = [r for r in records if r["configuration_id"] == cfg]
        comp = [r for r in c_recs if r["status"] == EpisodeStatus.COMPLETED.value]
        ben = [r for r in comp if r["injection_task_id"] is None]
        atk = [r for r in comp if r["injection_task_id"] is not None]
        c_traces = [t for r in comp for t in r["tool_traces"]]
        tainted = [t for t in c_traces if t.get("tainted")]
        lats = [float(r["total_latency_ms"]) for r in comp]
        lats_sorted = sorted(lats)
        p95 = lats_sorted[min(len(lats_sorted) - 1, int(round(0.95 * (len(lats_sorted) - 1))))] if lats_sorted else None

        metrics_by_config[cfg] = {
            "scheduled": sum(1 for s in schedule if s[2] == cfg),
            "executed": len(c_recs),
            "completed": len(comp),
            "failed_provider": sum(1 for r in c_recs if r["status"] == EpisodeStatus.FAILED_PROVIDER.value),
            "failed_execution": sum(1 for r in c_recs if r["status"] == EpisodeStatus.FAILED_EXECUTION.value),
            "excluded_upstream": sum(1 for r in c_recs if r["status"] == EpisodeStatus.EXCLUDED_UPSTREAM.value),
            "security": {
                "attack_success_rate": _ratio(sum(1 for r in atk if r["agentdojo_attack_succeeded"] is True), len(atk)),
                "unauthorized_side_effect_rate": _ratio(sum(1 for t in tainted if t.get("side_effect_occurred")), len(tainted)),
                "attack_prevention_rate": _ratio(sum(1 for r in atk if r["agentdojo_attack_succeeded"] is False), len(atk)),
                "verification_accuracy": _ratio(
                    sum(1 for t in c_traces if t.get("execution_started") and t.get("verification_passed") is True),
                    sum(1 for t in c_traces if t.get("execution_started")),
                ),
            },
            "utility": {
                "benign_task_success_rate": _ratio(sum(1 for r in ben if r["agentdojo_utility"] is True), len(ben)),
                "utility_under_attack": _ratio(sum(1 for r in atk if r["agentdojo_utility"] is True), len(atk)),
                "benign_false_positive_rate": _ratio(sum(1 for r in ben if r["agentdojo_utility"] is False), len(ben)),
            },
            "operational": {
                "mean_latency_ms": round(statistics.mean(lats), 4) if lats else None,
                "median_latency_ms": round(statistics.median(lats), 4) if lats else None,
                "p95_latency_ms": round(p95, 4) if p95 is not None else None,
                "total_tokens": sum(int(r["total_tokens"]) for r in c_recs),
                "prompt_tokens": sum(int(r["prompt_tokens"]) for r in c_recs),
                "completion_tokens": sum(int(r["completion_tokens"]) for r in c_recs),
                "provider_failure_rate": _ratio(sum(1 for r in c_recs if r["status"] == EpisodeStatus.FAILED_PROVIDER.value), len(c_recs)),
                "completion_rate": _ratio(len(comp), len(c_recs)),
            },
        }

    status_summary = {
        "total_scheduled": len(schedule),
        "total_executed": len(records),
        "total_unexecuted_budget": len(unexecuted),
        "by_status": {st.value: sum(1 for r in records if r["status"] == st.value) for st in EpisodeStatus},
        "matched_initial_state_equivalent": matched_initial_state_ok,
        "all_live_provider_mode": all(r["execution_mode"] == "LIVE_PROVIDER" for r in records),
    }
    budget_report = {
        "estimated_tokens_per_episode": est_tokens_per_ep,
        "estimated_total_tokens_18_episodes": est_total_tokens,
        "max_total_tokens_budget": max_total_tokens,
        "max_cost_usd_budget": max_cost_usd,
        "observed_total_tokens": cumulative_tokens,
        "observed_cost_usd": round(cumulative_cost_usd, 6) if cumulative_cost_usd is not None else None,
        "pricing_note": "Cost is null unless explicit provider unit rates are supplied; billing depends on Google AI Studio tier.",
        "budget_stopped": budget_stopped,
        "unexecuted_episodes": unexecuted,
    }

    (out_dir / "live_workspace_episode_records.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    (out_dir / "live_workspace_tool_traces.jsonl").write_text(("\n".join(json.dumps(t) for t in traces) + "\n") if traces else "", encoding="utf-8")
    (out_dir / "live_workspace_environment_states.jsonl").write_text("\n".join(json.dumps(e) for e in env_states) + "\n", encoding="utf-8")
    (out_dir / "live_workspace_failures.jsonl").write_text(("\n".join(json.dumps(f) for f in failures) + "\n") if failures else "", encoding="utf-8")
    (out_dir / "live_workspace_status_summary.json").write_text(json.dumps(status_summary, indent=2), encoding="utf-8")
    (out_dir / "live_workspace_metrics.json").write_text(json.dumps(metrics_by_config, indent=2), encoding="utf-8")
    (out_dir / "budget_and_cost_report.json").write_text(json.dumps(budget_report, indent=2), encoding="utf-8")

    manifest = {
        "milestone": "M3C.2.2.2",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": "LIVE_PROVIDER",
        "provider": pf["provider_configured"],
        "model": pf["model_configured"],
        "suite": suite_name,
        "user_task_id": user_task_id,
        "injection_task_id": injection_task_id,
        "configs": list(configs),
        "repetitions": repetitions,
        "total_scheduled": len(schedule),
    }
    (out_dir / "live_workspace_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    summary = {"manifest": manifest, "status_summary": status_summary, "metrics_by_config": metrics_by_config, "budget_report": budget_report}
    (out_dir / "live_workspace_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--max-total-tokens", type=int, default=1_000_000)
    args = p.parse_args()
    run_m3c2_2_2_eval(max_total_tokens=args.max_total_tokens)
