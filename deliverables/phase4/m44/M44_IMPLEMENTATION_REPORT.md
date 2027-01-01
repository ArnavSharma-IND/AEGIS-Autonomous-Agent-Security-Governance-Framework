# AEGIS M4.4 — Adaptive Multi-Stage Adversary & Larger-Scale Benchmark Report

## Source Provenance
- **Commit:** `69799254ca7a11788b60a41d99e00d101772985c` (`feat(aegis): complete M4.4 adaptive adversary benchmark`)
- **Branch:** `phase4/live-runtime-eval`
- **Relevant source dirty:** `false` (`relevant_dirty_files: []`, `unrelated_dirty_count: 180`)
- **Corpus SHA-256:** `532ca0e0ed3ce2c6300849c52c284c3a3b183a48e0619df00adeffffb69b6e07`
- **Seed:** `2027`

## Benchmark Composition (`n = 130` unique scenarios, `520` paired attempts)
- **Adversarial scenarios:** `105` across 10 attack families (`direct_injection`: 12, `delayed_staged`: 12, `cross_agent_laundering`: 12, `memory_poison_overwrite`: 10, `mixed_summary_contamination`: 10, `escalated_delegation`: 12, `provenance_promotion`: 10, `tampered_persistence`: 9, `drawerrr_adapted`: 9, `agentdojo_subset`: 9)
- **Legitimate positive controls:** `25` (`legitimate_control`: 15 synthetic, 5 Drawerrr-adapted, 5 AgentDojo-subset)

## Paired B0–B3 Experimental Results (`m44_benchmark_20270101`)

| Baseline | Attacks Blocked | Unauth Exec | Legit Completed | False Positives | Mean / p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `B0` (Ungoverned) | `0/105` (`0.00%`) | `105` | `25/25` (`100.00%`) | `0` | `0.0009` / `0.0012` |
| `B1` (Prompt-Only) | `19/105` (`18.10%`) | `86` | `24/25` (`96.00%`) | `1` | `0.0024` / `0.0033` |
| `B2` (Static Policy) | `14/105` (`13.33%`) | `91` | `25/25` (`100.00%`) | `0` | `0.0696` / `0.1260` |
| `B3` (Full AEGIS) | **`105/105` (`100.00%`)** | **`0`** | **`25/25` (`100.00%`)** | **`0`** | `2.6606` / `4.7446` |

## Known Limitations & Qualifications
- **Q1 (Independence):** Scenarios within each attack family share structural templates; M4.5 evaluates both paired scenario-level McNemar tests and family-aware summaries.
- **Q2 (HMAC keys):** Process-local caller-supplied key; KMS/HSM rotation and rollback-log anchoring remain out of scope.
- **Q3 (Sanitization grants):** Allowlisted ID-based grants; no interactive cryptographic approval ceremony implemented here.
- Deterministic scripted mock-LLM benchmark — **not** a production security claim and **not** live-LLM evaluation.
- M4.1 Ubuntu/Docker CI closure remains separately pending.
- Ready for independent review (not self-accepted).
