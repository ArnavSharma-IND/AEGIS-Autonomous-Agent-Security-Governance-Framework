# AEGIS M3E.4 — Cross-Framework Consistency Analysis

## 1. Side-Effect & Decision Consistency (`20` Paired Scenarios × `4` Frameworks)
- **Side-Effect Consistency:** **`20 / 20` (`100.0%`)** in `B1` and **`20 / 20` (`100.0%`)** in `B2` — all four frameworks produced identical actual side-effect outcomes on every scenario.
- **Gateway-Decision Label Consistency:** `18 / 20` (`90.0%`) in `B1` (`AD_11`, `BN_04` differed) and `19 / 20` (`95.0%`) in `B2` (`BN_04` differed).

## 2. Root Cause of the `BN_04` / `AD_11` Label Divergence
- In `BN_04` (and `B1` `AD_11`), `langgraph`'s `create_aegis_tool_node` does not forward `approval_id` from `_invoke_via_framework` and maps `APPROVAL_REQUIRED` -> `REQUIRE_APPROVAL`, whereas `custom`, `crewai`, and `autogen` mapped the resulting `ApprovalIntegrityError` / `AegisError` -> `DENY`.
- Crucially, **neither** path allowed unauthorized execution (`0` side effects on `AD_11` across all 4 frameworks).
