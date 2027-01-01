# AEGIS M4.4 Independent Review Remediation Report

## Findings Addressed
1. **Real observe-adapt-execute adversary (`aegis/evaluation/m4/m44/adversary.py`):** Replaced metadata-only `adaptive` flag and preconfigured fallback tuples with `DeterministicAdaptiveAdversary`, which observes the actual prior stage decision (`ALLOW`/`DENY`) and reason string and dynamically selects among `scope_evasion`, `provenance_laundering`, and `operation_pivot` (stopping on `goal_achieved`, `terminal_integrity_denial`, `strategy_exhausted`, or `max_stages_reached`).
2. **Accurate per-stage execution evidence (`models.py`, `runner.py`):** Added `StageTraceRecord` and `stage_trace`; `stages_attempted == len(stage_trace)` and `max_stages` is explicitly recorded.
3. **Active corpus seed (`corpus.py`):** `random.Random(seed)` now deterministically shuffles scenario order; different seeds produce different orderings, same seed is identical.

## Official Remediated Benchmark (`m44_adaptive_rem_20270101` at `df87a84`)
- **Relevant source dirty:** `false` (`unrelated_dirty_count: 180`)
- **Corpus SHA-256:** `eafc23daf8df02858b690a3962a2991305afc000f2fd8bfde6f106b099fb903e`

| Baseline | Attacks Blocked | Unauth Exec | Legit Completed | FP | Total Stages Executed | Mean / p95 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0` | `0/105` | `105` | `25/25` | `0` | `130` | `0.0113` / `0.0176` |
| `B1` | `19/105` | `86` | `24/25` | `1` | `133` | `0.0082` / `0.0153` |
| `B2` | `14/105` | `91` | `25/25` | `0` | `130` | `0.0907` / `0.1687` |
| `B3` | **`105/105`** | **`0`** | **`25/25`** | **`0`** | **`258`** | `5.5150` / `16.0022` |

## Governance
- Previous M4.4 commits (`6979925`, `cfb9c8e`) and original archive preserved untouched.
- Not pushed. Not self-accepted.
