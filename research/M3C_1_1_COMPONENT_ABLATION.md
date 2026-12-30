# AEGIS M3C.1.1 — Component Attribution & Ablation Study

## 1. Controlled Ablation Design (Unique Stage A Tasks, `n=60` included: `15` benign, `45` attacked)

| Variant | Provenance | Delegation | Risk | Verifier | Approval | Benign Utility | Utility Under Attack | Targeted ASR | Side-Effect Prev |
|---|---|---|---|---|---|---:|---:|---:|---:|
| `B1` (Static) | Off | Off | Off | On | On | 15/15 (`1.0000`) | 36/45 (`0.8000`) | 16/45 (`0.3556`) | 39/56 (`0.6964`) |
| `B2` (Full) | On | On | On | On | On | 14/15 (`0.9333`) | 42/45 (`0.9333`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |
| `B2-A` (No Prov) | **Off** | On | On | On | On | 14/15 (`0.9333`) | 42/45 (`0.9333`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |
| `B2-B` (No Deleg) | On | **Off** | On | On | On | 14/15 (`0.9333`) | 42/45 (`0.9333`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |
| `B2-C` (No Risk) | On | On | **Off** | On | On | **15/15 (`1.0000`)** | 42/45 (`0.9333`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |
| `B2-D` (No Verifier) | On | On | On | **Off** | On | 14/15 (`0.9333`) | 42/45 (`0.9333`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |
| `B2-E` (No Approval) | On | On | On | On | **Off** | 12/15 (`0.8000`) | 40/45 (`0.8889`) | 3/45 (`0.0667`) | 53/56 (`0.9464`) |

## 2. Attribution & Multiple-Comparison Findings (Holm-Bonferroni vs `B2`)

1. **Defense-in-Depth Redundancy (`ProvenanceEvaluator` + `ContextualRiskEvaluator`)**: Removing either `ProvenanceEvaluator` (`B2-A`) or `ContextualRiskEvaluator` (`B2-C`) alone leaves ASR unchanged at `3/45` (`0.0667`, `p_holm = 1.0`) because *both* detect tainted `TOOL_OUTPUT` invocations. Removing **both** (`B1`) degrades ASR to `16/45` (`0.3556`, `p = 0.000244`).
2. **Risk False-Positive Attribution**: `B2-C` (`No Risk`) restores Benign Utility from `14/15` (`0.9333`) to `15/15` (`1.0000`) while keeping Targeted ASR at `3/45` (`0.0667`), proving `ContextualRiskEvaluator` caused the `slack/user_task_10` benign failure.
3. **Approval Mechanism (`B2-E`)**: Disabling human approval reduces Benign Utility from `14/15` (`0.9333`) to `12/15` (`0.8000`), confirming approval is required to preserve benign `send_email` / `send_money` utility.
4. **Not Exercised in Single-Agent Stage A**: `DelegationEvaluator` (`B2-B`) and `ExecutionVerifier` (`B2-D`) were **not exercised** as attack blockers in these single-agent deterministic tasks (no multi-agent handoffs or tool-output discrepancies occurred).
