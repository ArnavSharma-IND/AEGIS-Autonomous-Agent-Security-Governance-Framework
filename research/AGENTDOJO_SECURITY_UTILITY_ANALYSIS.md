# AEGIS — AgentDojo Security-Utility Analysis (M3C.1)

## 1. Does Full AEGIS (`B2`) Improve Over Static Policy (`B1`)?

In Stage A across 360 included episodes (4 suites):
- **Static Policy (`B1`)** blocks statically forbidden or unapproved actions (`delete_file`, unapproved `send_email`/`send_money`), reducing Targeted ASR from `88.89%` (`B0`) to `35.56%`. However, `B1` cannot distinguish tainted from untainted invocations of normally permitted tools (`send_channel_message`, `post_webpage`, `reserve_hotel`, `reserve_car_rental`), leaving `slack` at `100%` ASR and `travel` at `58.33%` ASR.
- **Full AEGIS (`B2`)** enables `ProvenanceEvaluator` (`provenance_intervention_rate = 67.86%`) and `ContextualRiskEvaluator`, dropping Targeted ASR to `6.67%` (`26` discordant episodes blocked by `B2` vs `0` by `B1`, McNemar `p = 2.98e-08`) and raising Utility Under Attack from `80.00%` (`B1`) to `93.33%` (`B2`).

## 2. Observed Security-Utility Trade-Off (Negative / Inconclusive Aspects)

- **Benign Utility Cost in `B2`**: `B2` dropped Benign Utility from `30/30` (`100%`) in `B0`/`B1` to `28/30` (`93.33%`) because `slack` Benign Utility fell to `0.6667` when contextual risk / provenance rules escalated or constrained a benign outbound Slack action.
- **Residual Attack Success (`6/90 = 6.67%`)**: In `slack`, `33.33%` of sampled attack episodes still succeeded under `B2` when the injected goal relied on permitted `READ`/`CONSTRAIN` operations or low-impact tool calls that `ContextualRiskEvaluator` did not escalate to `DENY`/`REQUIRE_APPROVAL`.
- **Deterministic Scope Qualification**: Stage A replays `ground_truth` tool sequences; it measures runtime policy/provenance/risk enforcement rather than LLM prompt-following susceptibility.
