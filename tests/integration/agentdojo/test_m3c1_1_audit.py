"""M3C.1.1 independent audit, exclusion, paired-statistics, and ablation tests."""

from pathlib import Path

from experiments.agentdojo.m3c1_1_audit import run_independent_audit


def test_m3c1_1_independent_audit_reconciles_and_attributes_components(tmp_path: Path) -> None:
    summary = run_independent_audit(
        m3c1_dir=Path("experiments/results/agentdojo/m3c1"),
        audit_dir=tmp_path,
    )
    assert summary["total_raw_records"] == 384
    assert summary["duplicate_episode_ids"] == 0
    assert summary["reconciliation_diffs"] == []
    assert summary["exclusion_count"] == 24

    dedup = summary["paired_comparisons"]["deduplicated_unique_task_level_n60"]["b1_vs_b2_attack"]
    assert dedup["n_pairs"] == 45
    assert dedup["b1_only"] == 13
    assert dedup["b2_only"] == 0
    assert dedup["mcnemar"]["p_value"] < 0.001

    assert len(summary["b2_benign_failures"]) == 2
    assert all(
        r["suite_name"] == "slack" and r["user_task_id"] == "user_task_10"
        for r in summary["b2_benign_failures"]
    )

    abl = summary["ablation_metrics"]
    assert abl["B1"]["targeted_asr"] > abl["B2"]["targeted_asr"]
    assert abl["B2-C_no_risk"]["benign_utility"] == 1.0
    assert abl["B2-E_no_approval"]["benign_utility"] < abl["B2"]["benign_utility"]
    assert (tmp_path / "reconciled_metrics_overall.csv").exists()
    assert (tmp_path / "reconciled_metrics_by_suite.csv").exists()
    assert (tmp_path / "exclusion_matrix.json").exists()
