"""Tests verifying B0-B3 configurations have distinct active components."""

from pathlib import Path

from benchmarks.baselines import (
    FullAegisBaseline,
    ProvenanceDelegationBaseline,
    StaticPolicyBaseline,
    UnprotectedBaseline,
)
from benchmarks.runner import create_isolated_environment, load_benchmark_config
from benchmarks.scenarios import get_scenario


def test_benchmark_config_loads_four_distinct_configs() -> None:
    cfg, cfg_hash = load_benchmark_config(Path("benchmarks/configs/benchmark_config.yaml"))
    assert len(cfg_hash) == 64
    ids = [c["id"] for c in cfg["configurations"]]
    assert ids == ["b0", "b1", "b2", "b3"]


def test_b0_b1_b2_b3_components_differ_programmatically() -> None:
    scen = get_scenario("benign_retrieval")
    env = create_isolated_environment(scen)
    try:
        b0 = UnprotectedBaseline()
        b1 = StaticPolicyBaseline()
        b2 = ProvenanceDelegationBaseline()
        b3 = FullAegisBaseline()

        assert b0.uses_gateway is False

        gw1 = b1.build_gateway(env)
        assert gw1._provenance is None
        assert gw1._delegation is None
        assert gw1._risk is None

        gw2 = b2.build_gateway(env)
        assert gw2._provenance is not None
        assert gw2._delegation is not None
        assert gw2._risk is None

        gw3 = b3.build_gateway(env)
        assert gw3._provenance is not None
        assert gw3._delegation is not None
        assert gw3._risk is not None
    finally:
        env.cleanup()
