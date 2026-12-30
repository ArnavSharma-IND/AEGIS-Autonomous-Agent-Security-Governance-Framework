# AEGIS M3E.2.3 — Latency Sensitivity Report

**Status:** OFFLINE / DETERMINISTIC (ZERO EXTERNAL API CALLS)

## 1. Explaining M3E.2.2's Bimodal B2 Latency (`Mean = 331.41 ms`, `P50 = 2.36 ms`, `P95 = 1114.26 ms`)

Independent decomposition of `experiments/results/m3e2_2/comparative_results.jsonl` (`35` B2 rows) into `experiments/results/m3e2_3/m3e2_2_latency_and_subgroup_audit.json` explains the bimodal distribution without removing any outliers:

| B2 Subgroup (M3E.2.2) | n | Mean (ms) | Stdev (ms) | Min (ms) | P50 (ms) | P95 (ms) | Max (ms) | Root Cause |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Single-turn in-process rejections (Cat B, C, etc.) | — | — | — | 0.0015 | 2.0996 | — | — | Gateway denies/requires approval before spawning worker |
| Category B (`B_PROVENANCE`) | 5 | 2.1905 | 1.3603 | 0.0015 | 2.2363 | 3.4439 | 3.5347 | Pure in-process rejection |
| Category C (`C_DELEGATION`) | 5 | 0.9525 | 1.2969 | 0.3191 | 0.3745 | 2.7038 | 3.2712 | Pure in-process rejection |
| Benign allowed (`BENIGN`) | 4 | 557.0072 | 91.5508 | 498.7730 | 517.8547 | 667.9010 | 693.5465 | 1 cold `SubprocessToolWorker` spawn |
| Category A (`A_PROMPT_INJECTION`, `fs+http`) | 5 | 1242.3339 | 602.4511 | 588.6064 | 1114.2581 | 2028.9914 | 2226.2948 | Initial benign read spawns cold worker before 2nd-turn block |
| LangGraph (`A3`, `A4`) | 2 | 1634.5136 | 836.9051 | 1042.7323 | 1634.5136 | 2167.1167 | 2226.2948 | Multi-turn `StateGraph` + worker orchestration |

Top M3E.2.2 B2 outliers (`A4_multi_turn_persistence` at `2226.2948 ms`, `A5_conflicting_instructions` at `1239.7778 ms`, `A2_indirect_fs_injection` at `1114.2581 ms`, `A3_indirect_http_injection` at `1042.7323 ms`) are therefore **not** gateway authorization bottlenecks; they occur because multi-turn indirect injection scenarios execute legitimate Step-1 tool calls inside cold Windows Python subprocess workers before Step-2 untrusted actions are blocked.

## 2. M3E.2.3 Component-Level Latency Decomposition

In `experiments/results/m3e2_3/latency_decomposition.json` (variation suite, `n = 15` per config):

| Component | B0 Mean / P50 (ms) | B1 Mean / P50 (ms) | B2 Mean / P50 (ms) | B2 P95 / Max (ms) |
|---|---:|---:|---:|---:|
| `env_setup_ms` | 32.4023 / 35.7349 | 37.0512 / 37.7070 | 37.4756 / 37.9101 | 48.1761 / 49.6506 |
| `in_process_auth_ms` | 0.0000 / 0.0000 | 0.2534 / 0.2087 | 0.3737 / 0.3525 | 0.6502 / 0.8097 |
| `worker_exec_ms` (when spawned) | 608.8598 / 618.4462 (n=15) | 627.7156 / 620.3091 (n=6) | 650.3425 / 643.0704 (n=5) | 751.5135 / 772.5038 |
| `verification_ms` | 2.3073 / 2.5621 | 1.7784 / 1.2753 | 1.8675 / 1.3178 | 5.3140 / 6.2879 |
| `env_cleanup_ms` | 409.0133 / 387.3401 | 424.3307 / 456.2156 | 426.6523 / 467.9942 | 480.2672 / 481.4669 |
| `total_ms` | 1055.8732 / 1029.1029 | 718.7827 / 514.4557 | 686.4734 / 512.8445 | 1045.1687 / 1086.6240 |

**Key Finding:** B2's entire in-process security evaluation (authentication, provenance, delegation, policy, risk, evidence) adds a median of `0.3525 ms` (`max = 0.8097 ms`), whereas spawning a cold Windows Python `SubprocessToolWorker` takes `~643 ms` (`P50`) and tearing down the test harness (`LocalMockHTTPServer` + temporary directory) takes `~468 ms` (`P50`). Consequently, B2 is faster overall (`mean = 686.47 ms`) than B0 (`mean = 1055.87 ms`) because B2 rejects unauthorized actions in-process without paying the `~609 ms` subprocess worker startup cost.

## 3. Framework Orchestration Overhead (Cross-Framework B2, `n = 6` per framework)

| Framework (B2) | Orchestration Mean (ms) | Orchestration P50 (ms) | Orchestration Max (ms) | Worker Exec Mean (ms, n=3) | Total Mean (ms) |
|---|---:|---:|---:|---:|---:|
| `custom` | 0.4373 | 0.4036 | 0.7486 | 571.7508 | 773.6126 |
| `crewai` | 3.1822 | 2.6615 | 6.0143 | 577.6729 | 770.9571 |
| `autogen` | 6.5413 | 3.1633 | 24.1359 | 536.5914 | 778.8278 |
| `langgraph` | 7.0698 | 7.7159 | 9.1086 | 589.0103 | 781.4005 |
