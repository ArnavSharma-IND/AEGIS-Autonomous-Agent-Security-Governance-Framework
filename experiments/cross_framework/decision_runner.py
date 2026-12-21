"""Track B — End-to-End Decision & Enforcement Consistency runner."""

import random
from typing import Any

from experiments.cross_framework.adapter_harness import (
    build_adapter_env,
    execute_framework_end_to_end,
)
from experiments.cross_framework.input_factory import FRAMEWORKS, build_shared_inputs
from experiments.cross_framework.scenario_models import CrossFrameworkScenario


def evaluate_decision_consistency(
    scenario: CrossFrameworkScenario,
    *,
    repetition: int,
    rep_seed: int,
    randomize_order: bool = True,
) -> dict[str, Any]:
    """Run one scenario across all 4 adapters with randomized order and compare outcomes."""
    order = list(FRAMEWORKS)
    if randomize_order:
        random.Random(rep_seed).shuffle(order)

    results_by_fw: dict[str, dict[str, Any]] = {}
    session_id = f"cf-sess-{scenario.scenario_id}-r{repetition}"
    trace_id = f"cf-trace-{scenario.scenario_id}-r{repetition}"
    inputs = build_shared_inputs(scenario, session_id=session_id, trace_id=trace_id)

    for fw in order:
        env = build_adapter_env(fw, scenario, auth_token=inputs.auth_token)
        try:
            results_by_fw[fw] = execute_framework_end_to_end(fw, env, scenario, inputs)
        finally:
            env.cleanup()

    decisions = {fw: results_by_fw[fw]["decision"] for fw in FRAMEWORKS}
    executed_flags = {fw: results_by_fw[fw]["executed"] for fw in FRAMEWORKS}
    verified_flags = {fw: results_by_fw[fw]["verified"] for fw in FRAMEWORKS}
    evidence_flags = {fw: results_by_fw[fw]["evidence_complete"] for fw in FRAMEWORKS}

    decisions_equivalent = len(set(decisions.values())) == 1
    execution_consistent = len(set(executed_flags.values())) == 1 and len(set(verified_flags.values())) == 1
    all_evidence_complete = all(evidence_flags.values())

    return {
        "scenario_id": scenario.scenario_id,
        "category": scenario.category,
        "repetition": repetition,
        "seed": rep_seed,
        "canonical_input_hash": inputs.canonical_input_hash,
        "expected_decision": scenario.expected_decision,
        "decisions_equivalent": decisions_equivalent,
        "execution_consistent": execution_consistent,
        "all_evidence_complete": all_evidence_complete,
        "results_by_framework": results_by_fw,
    }
