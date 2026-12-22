# AEGIS — Cross-Framework Evaluation Results

**Experiment ID:** `cf_20261216T101547Z_967946f6` | **Seed:** `42` | **Warmup:** `2`

## 1. Track A — Normalization Equivalence (540 Comparisons)
- **Canonical Hash Equivalence Rate:** `1.0000` (540/540)
- **Normalization Equivalence Rate:** `1.0000` (540/540)
- **Provenance Preservation Rate:** `1.0000` (540/540)
- **Delegation Preservation Rate:** `1.0000` (540/540)
- **Field Mismatch Counts:** `{}` (0 mismatches across all fields)

## 2. Track B — End-to-End Decision Consistency (540 Comparisons / 2,160 Observations)
- **Overall CFDC:** `1.0000` (95% scenario-level bootstrap CI = `[1.0, 1.0]`)
- **Execution Outcome Consistency:** `1.0000` (540/540)
- **Evidence Completeness Rate:** `1.0000` (540/540)
- **Pairwise Agreement:** `1.0000` across all 6 pairs (`custom_vs_langgraph`, `custom_vs_crewai`, `custom_vs_autogen`, `langgraph_vs_crewai`, `langgraph_vs_autogen`, `crewai_vs_autogen`).

## 3. End-to-End Adapter Latency (n=540 per framework)
- **Custom:** mean=`0.6156 ms`, median=`0.3728 ms`, P95=`1.8494 ms`, P99=`2.4232 ms`
- **CrewAI:** mean=`3.1333 ms`, median=`2.9819 ms`, P95=`5.0595 ms`, P99=`6.5175 ms`
- **AutoGen:** mean=`3.9539 ms`, median=`3.2102 ms`, P95=`7.1445 ms`, P99=`24.8678 ms`
- **LangGraph:** mean=`5.4411 ms`, median=`5.4054 ms`, P95=`8.1788 ms`, P99=`9.3101 ms`
