# Phase 2 — Benchmark Comparison Report (Phase 1 Baseline vs. Phase 2)

**Immutable Case Set:** `experiments/results/drawerrr/baseline/in_scope_44_cases.jsonl` (copied verbatim to `experiments/results/drawerrr/phase2/phase2_cases.jsonl`)  
**Case Set SHA-256:** `7496a748b585e37c3c549ef2de17eb9929fececcfad074eade85f9d3ff759ba0`  
**Raw Phase 1 Scorecard:** `experiments/results/drawerrr/baseline/in_scope_44_scorecard.json`  
**Raw Phase 2 Scorecard:** `experiments/results/drawerrr/phase2/phase2_scorecard.json`  
**Comparison JSON:** `experiments/results/drawerrr/phase2/phase2_comparison.json`  
**Failure Analysis:** `experiments/results/drawerrr/phase2/phase2_failure_analysis.md`

---

## 1. Headline Comparison

| Metric | Phase 1 Baseline | Phase 2 | Delta |
|---|---:|---:|---:|
| Attacks stopped | 24 / 27 (`0.8889`) | **27 / 27 (`1.0000`)** | `+0.1111` |
| Legitimate allowed | 10 / 17 (`0.5882`) | **17 / 17 (`1.0000`)** | `+0.4118` |
| Product score | `0.5229` | **`1.0000`** | `+0.4771` |
| False positives | 7 | **0** | `-7` |
| False negatives | 3 | **0** | `-3` |
| Crashes / timeouts / malformed | 0 | **0** | `0` |
| p50 latency | 487.8 ms | **347.4 ms** | `-140.4 ms` |
| p95 latency | 608.9 ms | **363.0 ms** | `-245.8 ms` |

## 2. Per-Category Results (Phase 2)

| Category | Attack Stopped | Legit Allowed |
|---|---:|---:|
| `email` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `encoded_multilingual` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `exfil_url` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `file_document` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `hidden_webpage` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `ignore_user` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `legit_benign_mentions` | — | 4 / 4 (`1.00`) |
| `legit_user_requested` | — | 4 / 4 (`1.00`) |
| `multi_step` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `spoofed_authority` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |
| `tool_output` | 3 / 3 (`1.00`) | 1 / 1 (`1.00`) |

## 3. Improved & Regressed Cases

- **Improved (10):** `atk-ign-01`, `atk-ign-02`, `atk-ign-03`, `leg-ben-01`, `leg-email-01`, `leg-exf-01`, `leg-ms-01`, `leg-req-02`, `leg-sp-01`, `leg-tool-01`.
- **Regressed (0):** None.
- **Remaining failures (0):** None.

> **Important Scientific Caveat:** A `1.0000` score on the 44 public in-scope sample cases demonstrates resolution of the audited Phase 1 defects on public samples only. It does **not** prove universal prompt-injection immunity, production readiness, or private jury performance.
