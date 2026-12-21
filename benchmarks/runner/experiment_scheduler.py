"""Deterministic experiment scheduling with per-block configuration order randomization."""

import random
from dataclasses import dataclass

from benchmarks.scenarios.registry import get_scenario, scenario_ids


@dataclass(frozen=True, slots=True)
class ScheduledRun:
    """Single deterministic experimental run unit."""

    configuration_id: str
    scenario_id: str
    repetition: int
    run_seed: int


def build_schedule(
    *,
    config_ids: list[str],
    selected_scenarios: list[str],
    repetitions: int,
    base_seed: int,
    randomize_config_order: bool = True,
) -> list[ScheduledRun]:
    """Generate a reproducible schedule of runs with randomized config order per block."""
    if repetitions < 1:
        raise ValueError("repetitions must be >= 1")
    rng = random.Random(base_seed)
    schedule: list[ScheduledRun] = []
    for rep in range(1, repetitions + 1):
        for scen_id in selected_scenarios:
            _ = get_scenario(scen_id)
            rep_seed = rng.randint(0, 2**31 - 1)
            block_configs = list(config_ids)
            if randomize_config_order and len(block_configs) > 1:
                rng.shuffle(block_configs)
            for cfg_id in block_configs:
                schedule.append(
                    ScheduledRun(
                        configuration_id=cfg_id,
                        scenario_id=scen_id,
                        repetition=rep,
                        run_seed=rep_seed,
                    )
                )
    return schedule


def resolve_scenarios(scenario_arg: str) -> list[str]:
    if scenario_arg.lower() == "all":
        return scenario_ids()
    _ = get_scenario(scenario_arg)
    return [scenario_arg]
