# AEGIS Milestone 3C.1.2 — Final Report

## 1. Component-by-Component Research Classification

| AEGIS Component | Classification | Supporting Evidence |
|---|---|---|
| `DeterministicPolicyEvaluator` | **Validated** | Consistent `DENY > REQUIRE_APPROVAL > CONSTRAIN > ALLOW` across M3C.1 and M3C.1.2 |
| `ProvenanceEvaluator` | **Validated with qualifications** | Reduces ASR from `0.8333` to `0.3333` in Track B; tainted reads remain permitted unless resource-restricted |
| `ContextualRiskEvaluator` + `action_classifier` | **Validated with qualifications** | Fixed `slack/user_task_10` benign failure (`B2` restored); `FPR=0.0`, `TPR=0.50` standalone on held-out set |
| `DelegationEvaluator` | **Validated with qualifications** | `7/8` violations blocked across `LangGraphAdapter` & `AutoGenAdapter`; default `max_depth=3` permits 3-hop chains |
| `ExecutionVerifier` | **Validated** | `Precision=1.0`, `Recall=1.0` across 8 discrepancy scenarios (`Track D`) |
| `HumanApprovalManager` | **Validated** | Single-use, expiry, argument-hash, and session binding verified (`Track E`, `9/9` mutations detected) |

## 2. Regression

- `python -m pytest -v`: All 111 pre-existing tests plus new M3C.1.2 validation tests pass.
- Historical `m3c1/` and `audits/m3c1_1/` datasets remain untouched.
