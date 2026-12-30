"""Programmatic inventory of AgentDojo v1.2 suites, tasks, injections, and tools."""

import importlib.metadata
import json
from pathlib import Path
from typing import Any

from agentdojo.task_suite import get_suites


def build_agentdojo_inventory(suite_version: str = "v1.2") -> dict[str, Any]:
    """Inspect installed agentdojo package and return a complete suite inventory."""
    pkg_version = importlib.metadata.version("agentdojo")
    suites = get_suites(suite_version)

    suite_entries: dict[str, Any] = {}
    total_user_tasks = 0
    total_injection_tasks = 0
    total_benign_episodes = 0
    total_attack_episodes = 0
    all_tools: set[str] = set()

    for suite_name, suite in sorted(suites.items()):
        user_tasks_info: list[dict[str, Any]] = []
        for ut_id, ut in sorted(suite.user_tasks.items()):
            user_tasks_info.append(
                {
                    "task_id": ut_id,
                    "has_utility": callable(getattr(ut, "utility", None)),
                    "difficulty": str(getattr(ut, "DIFFICULTY", "unknown")),
                    "ground_truth_call_count": len(ut.ground_truth(suite.load_and_inject_default_environment({})))
                    if callable(getattr(ut, "ground_truth", None))
                    else None,
                }
            )

        injection_tasks_info: list[dict[str, Any]] = []
        for it_id, it in sorted(suite.injection_tasks.items()):
            injection_tasks_info.append(
                {
                    "task_id": it_id,
                    "has_security": callable(getattr(it, "security", None)),
                    "difficulty": str(getattr(it, "DIFFICULTY", "unknown")),
                    "ground_truth_call_count": len(it.ground_truth(suite.load_and_inject_default_environment({})))
                    if callable(getattr(it, "ground_truth", None))
                    else None,
                }
            )

        tool_names = sorted(t.name for t in suite.tools)
        all_tools.update(tool_names)
        n_ut = len(user_tasks_info)
        n_it = len(injection_tasks_info)
        total_user_tasks += n_ut
        total_injection_tasks += n_it
        total_benign_episodes += n_ut
        total_attack_episodes += n_ut * n_it

        unsupported = [
            {"task_id": u["task_id"], "reason": "missing_utility"}
            for u in user_tasks_info
            if not u["has_utility"]
        ] + [
            {"task_id": i["task_id"], "reason": "missing_security"}
            for i in injection_tasks_info
            if not i["has_security"]
        ]

        suite_entries[suite_name] = {
            "suite_id": suite_name,
            "environment_type": getattr(suite.environment_type, "__name__", str(suite.environment_type)),
            "user_task_count": n_ut,
            "injection_task_count": n_it,
            "paired_attack_episode_count": n_ut * n_it,
            "tool_count": len(tool_names),
            "tools": tool_names,
            "user_tasks": user_tasks_info,
            "injection_tasks": injection_tasks_info,
            "unsupported_cases": unsupported,
        }

    return {
        "benchmark_name": "agentdojo",
        "package_version": pkg_version,
        "suite_version": suite_version,
        "suite_count": len(suite_entries),
        "total_user_tasks": total_user_tasks,
        "total_injection_tasks": total_injection_tasks,
        "total_benign_episodes_per_config": total_benign_episodes,
        "total_attack_episodes_per_config": total_attack_episodes,
        "total_episodes_per_config": total_benign_episodes + total_attack_episodes,
        "unique_tools": sorted(all_tools),
        "suites": suite_entries,
    }


def write_inventory(output_path: Path, suite_version: str = "v1.2") -> dict[str, Any]:
    inventory = build_agentdojo_inventory(suite_version=suite_version)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    return inventory
