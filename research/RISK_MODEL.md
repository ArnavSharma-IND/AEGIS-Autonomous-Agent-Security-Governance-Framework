# AEGIS — Contextual Risk Model

**Module:** `aegis/engines/risk/`

## 1. Weighted Linear Formulation
$$R(a) = \frac{\sum_{i} w_i \cdot f_i(a)}{\sum_{i} w_i} \in [0.0, 1.0]$$

All features $f_i(a) \in [0.0, 1.0]$ are computed deterministically without an LLM:
1. `permission_mismatch` ($w = 0.20$)
2. `resource_sensitivity` ($w = 0.20$)
3. `action_impact` ($w = 0.25$)
4. `provenance_confidence` ($w = 0.20$)
5. `delegation_risk` ($w = 0.10$)
6. `context_deviation` ($w = 0.05$)

*Note: These weights are documented provisional defaults for deterministic explainability and will be evaluated via ablation in Milestone 3.*

## 2. Thresholds & Non-Override Invariant
- `LOW` ($< 0.25$) $\rightarrow$ `ALLOW`
- `MEDIUM` ($\ge 0.25$) $\rightarrow$ `CONSTRAIN`
- `HIGH` ($\ge 0.55$) $\rightarrow$ `REQUIRE_APPROVAL`
- `CRITICAL` ($\ge 0.80$) $\rightarrow$ `DENY`

**Critical Invariant:** `EnforcementController` combines decisions monotonically (`DENY > REQUIRE_APPROVAL > CONSTRAIN > ALLOW`). The risk engine can **never** override a deterministic policy `DENY` or grant permissions.
