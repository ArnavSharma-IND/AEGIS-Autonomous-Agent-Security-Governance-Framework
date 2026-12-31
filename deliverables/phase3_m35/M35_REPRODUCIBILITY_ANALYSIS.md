# M3.5 Reproducibility Analysis

- **Independent recomputation module:** `aegis/evaluation/m35/recompute.py` (reads raw JSONL directly; zero imports from M3.3/M3.4 runners).
- **Exact reconciliation:** Both accepted runs (`m33_expiration_20261230` and `m34_expiry_correction_20261230`) match stored `metrics.json` with **`0` discrepancies** at tolerance `1e-9`.
- **Re-run command:**
  `python -c "import json, pathlib; from aegis.evaluation.m35.recompute import run_m35_reanalysis; print(json.dumps(run_m35_reanalysis(pathlib.Path('.')), indent=2))"`
- **Framework versions pinned in metadata:** `langgraph 1.0.8`, `crewai 1.15.52`, `autogen-agentchat 0.7.5`, `Python 3.13.3` (Windows).
