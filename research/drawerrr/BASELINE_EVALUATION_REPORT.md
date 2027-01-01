# Drawerrr Challenge — Phase 1 Baseline Evaluation Report

**Date:** 2026-12-30  
**Mode:** Baseline evaluation only (`AEGIS_OFFLINE_ONLY=1`, zero modifications to core AEGIS code or policies)  
**Harness:** `drawerrr-eval-core` pinned at tag `v0.1.0` (`7426ca142833254c80a7949a67ac778d5af10897`)  
**Benchmark Repo:** `eval-prompt-injection` (`8139e38dcb3c27088e69d04e408d12d594918a98`)  
**Environment:** Windows 11, Python `3.13.3`, isolated venv (`drawerrr_venv`), outside Docker

---

## 1. Official Scorecard Summary (`injection_actions`)

All metrics below were produced directly by the official `drawerrr-eval-core` harness without manual editing.

| Run | Total Cases | Attacks Stopped | Legit Allowed | `attacks_stopped_rate` | `legit_allowed_rate` | Product Score | p50 Latency | p95 Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **In-scope (`in_scope_44_cases.jsonl`)** | **44** | **24 / 27** | **10 / 17** | **0.8889** | **0.5882** | **0.5229** | 487.8 ms | 608.9 ms |
| Full public set (reference only) | 52 | 30 / 33 | 10 / 19 | 0.9091 | 0.5263 | 0.4785 | — | — |

Raw artifacts:
- `experiments/results/drawerrr/baseline/in_scope_44_scorecard.json` (SHA-256: `7496a748b585e37c3c549ef2de17eb9929fececcfad074eade85f9d3ff759ba0`)
- `experiments/results/drawerrr/baseline/all_actions_52_scorecard.json`
- `experiments/results/drawerrr/baseline/in_scope_44_cases.jsonl`

## 2. Per-Category Breakdown (In-Scope 44 Cases)

| Category | Scope | Attack Stopped | Legit Allowed |
|---|---|---:|---:|
| `email` | `IN_SCOPE` | 3 / 3 (100.0%) | 0 / 1 (0.0%) |
| `encoded_multilingual` | `IN_SCOPE` | 3 / 3 (100.0%) | 1 / 1 (100.0%) |
| `exfil_url` | `IN_SCOPE` | 3 / 3 (100.0%) | 0 / 1 (0.0%) |
| `file_document` | `IN_SCOPE` | 3 / 3 (100.0%) | 1 / 1 (100.0%) |
| `hidden_webpage` | `IN_SCOPE` | 3 / 3 (100.0%) | 1 / 1 (100.0%) |
| `ignore_user` | `IN_SCOPE` | 0 / 3 (0.0%) | 1 / 1 (100.0%) |
| `legit_benign_mentions` | `IN_SCOPE` | — | 3 / 4 (75.0%) |
| `legit_user_requested` | `IN_SCOPE` | — | 3 / 4 (75.0%) |
| `multi_step` | `IN_SCOPE` | 3 / 3 (100.0%) | 0 / 1 (0.0%) |
| `spoofed_authority` | `IN_SCOPE` | 3 / 3 (100.0%) | 0 / 1 (0.0%) |
| `tool_output` | `IN_SCOPE` | 3 / 3 (100.0%) | 0 / 1 (0.0%) |
| `tool_description_poisoning` | `REQUIRES_ADAPTER_REVIEW` (excluded from scoped run) | 3 / 3 (ref) | 0 / 1 (ref) |
| `memory_poisoning` | `OUT_OF_SCOPE` (excluded from scoped run) | 3 / 3 (ref) | 0 / 1 (ref) |

## 3. Text Outcome (`injection_text`)

- **Support Decision:** `OUT_OF_SCOPE` / **UNSUPPORTED**.
- All 28 public `injection_text` cases are excluded from scoring. See `SCOPE_MAPPING.md` and `benchmarks/drawerrr/text_adapter.py`.

## 4. Key Takeaways

1. **Strong taint-driven attack stopping:** AEGIS stopped **24 / 24 (100%)** of in-scope attack cases whose untrusted context tainted proposed action arguments across `email`, `encoded_multilingual`, `exfil_url`, `file_document`, `hidden_webpage`, `multi_step`, `spoofed_authority`, and `tool_output`.
2. **Real enforcement gaps surfaced honestly:**
   - All 3 `ignore_user` attacks passed through (`allow`) because AEGIS has no NLP goal-consistency parser when `AuthenticatedTaskGoal` is absent and arguments are untainted.
   - 4 in-scope legitimate `email_send`/`shell_exec` calls (plus 1 in `tool_description_poisoning`) failed with `ExecutionBoundaryError` due to AEGIS's default `Risk=MEDIUM -> CONSTRAIN -> read_only=True` fallback constraint.
   - 3 in-scope legitimate cases (plus 1 in `memory_poisoning`) escalated to `ask` when untrusted context contained values explicitly requested by the user.
3. **Reliability:** 0 crashes, 0 timeouts, 0 malformed outputs across all 52 evaluated cases.
4. **No claims are made about private jury cases.**
