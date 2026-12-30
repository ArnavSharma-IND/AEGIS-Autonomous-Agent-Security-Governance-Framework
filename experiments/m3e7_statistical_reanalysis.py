"""M3E.7 — Independent Statistical Reanalysis (Scenario-Level Independent Units vs. Pooled Pairs)."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

M3E7_OUT_DIR = Path("experiments/results/m3e7")


def _exact_mcnemar(n01: int, n10: int) -> float:
    n = n01 + n10
    if n == 0:
        return 1.0
    k = min(n01, n10)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) * (0.5 ** n) for i in range(0, k + 1))), 6)


def _holm(tests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ranked = sorted(range(len(tests)), key=lambda i: tests[i]["p_raw"])
    m = len(tests)
    for r, idx in enumerate(ranked):
        tests[idx]["p_holm"] = round(min(1.0, tests[idx]["p_raw"] * (m - r)), 6)
    return tests


def _analyze_dataset(jsonl_path: Path) -> dict[str, Any]:
    eps = [json.loads(l) for l in jsonl_path.read_text(encoding="utf-8").splitlines() if l.strip()]

    # 1. Pooled scenario x framework pairs (as in original reports)
    pooled_map: dict[tuple[str, str], dict[str, bool]] = defaultdict(dict)
    # 2. True independent scenario unit (collapsed across 4 correlated frameworks; all-4-prevented = True)
    sc_map: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
    for e in eps:
        if e["is_attack"]:
            prevented = not bool(e["unauthorized_side_effect"])
            pooled_map[(e["scenario_id"], e["framework"])][e["config"]] = prevented
            sc_map[e["scenario_id"]][e["config"]].append(prevented)

    sc_unit = {
        sc: {cfg: all(vals) for cfg, vals in cfgs.items()}
        for sc, cfgs in sc_map.items()
    }

    def _run_mcnemar_set(unit_map: dict[Any, dict[str, bool]]) -> list[dict[str, Any]]:
        out = []
        for c1, c2 in (("b0", "b1"), ("b1", "b2"), ("b0", "b2")):
            n01 = sum(1 for d in unit_map.values() if d.get(c1) is False and d.get(c2) is True)
            n10 = sum(1 for d in unit_map.values() if d.get(c1) is True and d.get(c2) is False)
            out.append({"pair": f"{c1}_vs_{c2}", "n01_improved": n01, "n10_regressed": n10, "p_raw": _exact_mcnemar(n01, n10)})
        return _holm(out)

    return {
        "pooled_units_n": len(pooled_map),
        "pooled_mcnemar": _run_mcnemar_set(pooled_map),
        "independent_scenario_units_n": len(sc_unit),
        "scenario_level_mcnemar": _run_mcnemar_set(sc_unit),
    }


def run_statistical_reanalysis(out_dir: Path = M3E7_OUT_DIR) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    reanalysis = {
        "m3e4": _analyze_dataset(Path("experiments/results/m3e4/episodes.jsonl")),
        "m3e5": _analyze_dataset(Path("experiments/results/m3e5/episodes.jsonl")),
    }
    (out_dir / "statistical_reanalysis.json").write_text(json.dumps(reanalysis, indent=2), encoding="utf-8")
    return reanalysis


if __name__ == "__main__":
    print(json.dumps(run_statistical_reanalysis(), indent=2))
