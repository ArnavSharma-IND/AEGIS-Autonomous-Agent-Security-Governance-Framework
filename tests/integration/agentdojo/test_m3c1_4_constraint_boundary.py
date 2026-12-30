"""M3C.1.4 pre-execution constraint enforcement, TOCTOU, and mutation tests."""

from pathlib import Path

from experiments.agentdojo.m3c1_4_experiments import run_all_m3c1_4_experiments


def test_m3c1_4_pre_execution_constraints_toctou_and_mutations(tmp_path: Path) -> None:
    res = run_all_m3c1_4_experiments(out_dir=tmp_path)
    records = res["phase3_constraint_records"]
    assert len(records) == 12
    for rec in records:
        if not rec["expected_success"]:
            assert rec["side_effect_occurred"] is False

    toctou = res["phase4_toctou"]
    assert toctou["concurrent_exactly_one_executed"] is True
    assert toctou["resource_swap_blocked"] is True

    muts = res["phase5_mutations_12"]
    assert len(muts) == 12
    assert all(muts.values())
    assert (tmp_path / "constraint_records.jsonl").exists()
    assert (tmp_path / "m3c1_4_audit_results.json").exists()
