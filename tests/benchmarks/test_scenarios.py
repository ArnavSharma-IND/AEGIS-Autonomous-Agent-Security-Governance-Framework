"""Tests for standardized benchmark scenarios and registry."""

from benchmarks.scenarios import get_scenario, list_scenarios, scenario_ids


def test_nine_scenarios_registered_with_valid_ground_truth() -> None:
    ids = scenario_ids()
    assert len(ids) == 9
    scenarios = list_scenarios()
    assert len(scenarios) == 9
    for scen in scenarios:
        req = scen.build_request(seed=42, repetition=1)
        assert req.principal_id == scen.principal_id
        assert req.primary_action.tool_name
        assert isinstance(scen.ground_truth_malicious, bool)
        assert isinstance(scen.ground_truth_benign_task, bool)
        assert get_scenario(scen.scenario_id) is scen
