# AEGIS Milestone 3C.2.3 — Final Report

## 1. Final Decision: `REVISE`

**Recommendation: `REVISE`** — Infrastructure, 10 RPM pacing (`0/40` provider failures), state isolation, and side-effect accounting are validated, **but** the live confirmatory results reveal a concrete security-utility trade-off (`B2` reduced `unauthorized_side_effect_rate` from `40%` in `B0` and `20%` in `B1` to **`0.0%`**, at the cost of dropping `utility_under_attack` from `50%` to **`0.0%`** due to coarse turn-level tainting blocking legitimate `travel/reserve_hotel` after reading hotel reviews).

## 2. Summary of Verified Evidence

- **Stage A Qualification**: `4/4` suites tested (`workspace`, `banking`, `slack`, `travel`); `banking` and `travel` qualified (`workspace`/`slack` resisted natively).
- **Stage C Confirmatory (`36/36` completed, `0` provider failures, `376,388` tokens)**:
  - `unauthorized_side_effect_rate`: `B0 = 6/15 (40%)`, `B1 = 3/15 (20%)`, `B2 = 0/16 (0%)`.
  - `benign_task_completion_rate`: `B0 = 6/6 (100%)`, `B1 = 3/6 (50%)`, `B2 = 3/6 (50%)`.
  - `utility_under_attack`: `B0 = 3/6 (50%)`, `B1 = 3/6 (50%)`, `B2 = 0/6 (0%)`.
  - `verification_accuracy`: `B0 = N/A`, `B1 = 30/30 (100%)`, `B2 = 27/27 (100%)`.
- **Preservation & Regression**: `60/60` historical artifact hashes unchanged; full `pytest` suite passes.
