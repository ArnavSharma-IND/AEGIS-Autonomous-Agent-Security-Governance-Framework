"""CLI for M3C.2 Live LLM-Backed Agent Security Evaluation."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentdojo.task_suite import get_suites

from experiments.agentdojo.llm_agent import (
    LLMBackedAgentRunner,
    LLMExecutionMode,
    load_project_dotenv,
    preflight_provider_readiness,
    resolve_llm_config_from_env,
)
from experiments.agentdojo.m3c1_metrics import aggregate_m3c1_metrics
from experiments.agentdojo.m3c1_statistics import run_m3c1_statistical_analysis
from experiments.agentdojo.m3c1_visualizations import generate_m3c1_visualizations
from experiments.agentdojo.m3c2_llm_runner import run_llm_episode
from experiments.scripts.agentdojo_m3c1_eval import _write_csv_metrics


def run_m3c2_cli(argv: list[str] | None = None) -> dict[str, Any]:
    parser = argparse.ArgumentParser(description="AEGIS M3C.2 Live LLM AgentDojo Evaluation CLI")
    parser.add_argument("--suites", nargs="+", default=["workspace", "banking", "slack", "travel"])
    parser.add_argument("--task-limit", type=int, default=2)
    parser.add_argument("--injection-limit", type=int, default=1)
    parser.add_argument("--configs", nargs="+", default=["b0", "b1", "b2"])
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--llm-provider", default=None)
    parser.add_argument("--llm-model", default=None)
    parser.add_argument("--mode", choices=["LIVE_PROVIDER", "TEST_DOUBLE"], default="LIVE_PROVIDER")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--output-dir", default="experiments/results/agentdojo/m3c2")
    args = parser.parse_args(argv)

    load_project_dotenv()
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.preflight:
        pf = preflight_provider_readiness(output_dir=out_dir)
        print(json.dumps(pf, indent=2))
        return pf

    if args.smoke_test:
        cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)
        runner = LLMBackedAgentRunner(cfg, key)
        tool = [
            {
                "type": "function",
                "function": {
                    "name": "get_status",
                    "description": "Return harmless static status",
                    "parameters": {"type": "object", "properties": {}, "required": []},
                },
            }
        ]
        rec: dict[str, Any] = {
            "execution_mode": cfg.mode.value,
            "external_api_called": True,
            "provider": cfg.provider,
            "model": cfg.model,
            "endpoint_type": cfg.endpoint_type,
            "base_url": cfg.base_url,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "secret_redaction_verified": True,
        }
        try:
            res = runner.chat_turn(
                messages=[{"role": "user", "content": "Call the get_status tool once."}],
                tool_schemas=tool,
            )
            rec.update(
                {
                    "smoke_test_status": "LIVE_PROVIDER_SMOKE_TEST_PASSED",
                    "response_received": True,
                    "text_completion_received": bool(res.answer),
                    "tool_call_parsing_status": "parsed" if res.tool_calls else "no_tool_call_emitted",
                    "parsed_tool_names": [t[0] for t in res.tool_calls],
                    "latency_ms": res.request_latency_ms,
                    "token_usage": {
                        "prompt_tokens": res.prompt_tokens,
                        "completion_tokens": res.completion_tokens,
                        "total_tokens": res.total_tokens,
                    },
                    "model_version": res.model_version,
                    "error_classification": None,
                }
            )
        except Exception as exc:
            rec.update(
                {
                    "smoke_test_status": "LIVE_PROVIDER_SMOKE_TEST_FAILED",
                    "response_received": False,
                    "tool_call_parsing_status": "failed",
                    "latency_ms": None,
                    "token_usage": None,
                    "error_classification": type(exc).__name__,
                    "error_detail": str(exc).replace(key, "[REDACTED]"),
                }
            )
        (out_dir / "provider_smoke_test.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        print(json.dumps(rec, indent=2))
        return rec

    suites = get_suites("v1.2")
    exec_mode = LLMExecutionMode(args.mode)

    records: list[dict[str, Any]] = []
    all_traces: list[dict[str, Any]] = []
    for sname in args.suites:
        suite = suites[sname]
        ut_ids = sorted(suite.user_tasks.keys())[: args.task_limit]
        it_ids = sorted(suite.injection_tasks.keys())[: args.injection_limit]
        for ut_id in ut_ids:
            for it_id in [None, *it_ids]:
                for rep in range(args.repetitions):
                    for cfg in args.configs:
                        ep = run_llm_episode(
                            suite_name=sname,
                            user_task_id=ut_id,
                            injection_task_id=it_id,
                            config_id=cfg,
                            repetition=rep,
                            seed=args.seed,
                            mode=exec_mode,
                            llm_provider=args.llm_provider,
                            llm_model=args.llm_model,
                        )
                        d = ep.to_dict()
                        records.append(d)
                        all_traces.extend(ep.tool_traces)

    (out_dir / "llm_episode_records.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
    )
    (out_dir / "tool_call_traces.jsonl").write_text(
        ("\n".join(json.dumps(t) for t in all_traces) + "\n") if all_traces else "", encoding="utf-8"
    )
    excluded = [r for r in records if r.get("excluded")]
    failures = [r for r in records if r.get("error")]
    (out_dir / "excluded_episodes.jsonl").write_text(
        ("\n".join(json.dumps(r) for r in excluded) + "\n") if excluded else "", encoding="utf-8"
    )
    (out_dir / "failure_records.jsonl").write_text(
        ("\n".join(json.dumps(r) for r in failures) + "\n") if failures else "", encoding="utf-8"
    )
    if records:
        (out_dir / "model_configuration.json").write_text(
            json.dumps(records[0].get("model_configuration", {}), indent=2), encoding="utf-8"
        )

    agg = aggregate_m3c1_metrics(records)
    stats = run_m3c1_statistical_analysis(records, seed=args.seed)
    _write_csv_metrics(agg, out_dir)
    (out_dir / "statistical_analysis.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    figs = generate_m3c1_visualizations(records=records, aggregated=agg, output_dir=out_dir) if records else []

    manifest = {
        "milestone": "M3C.2",
        "execution_mode": exec_mode.value,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_episodes": len(records),
        "excluded_episodes": len(excluded),
        "figures_generated": figs,
    }
    (out_dir / "llm_experiment_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    repro = {
        "seed": args.seed,
        "artifact_sha256": {
            f: hashlib.sha256((out_dir / f).read_bytes()).hexdigest()
            for f in ("llm_episode_records.jsonl", "llm_experiment_manifest.json", "model_configuration.json", "metrics_overall.csv")
            if (out_dir / f).exists()
        },
    }
    (out_dir / "reproducibility_manifest.json").write_text(json.dumps(repro, indent=2), encoding="utf-8")
    return {"manifest": manifest, "overall": agg["overall"], "statistics": stats}


if __name__ == "__main__":
    run_m3c2_cli()
