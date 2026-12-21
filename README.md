# AEGIS — Autonomous Agent Security & Governance Framework

**AEGIS** is a framework-independent runtime assurance layer for monitoring, authenticating, authorizing, constraining, verifying, and auditing tool calls made by autonomous AI agents.

> **Research Status:** Controlled research prototype (`M3A–M3F`). Not production-hardened; licensed under the [MIT License](LICENSE).

## Architecture Summary

AEGIS intercepts tool requests from heterogeneous agent frameworks (`Custom`, `LangGraph`, `CrewAI`, `AutoGen`), normalizes them into a canonical `ActionEnvelope`, and enforces security controls inside `CanonicalActionGateway` before dispatching to an HMAC-SHA256 authenticated `SubprocessToolWorker` and independent `ExecutionVerifier`:

- **Authentication:** `LocalPrincipalAuthenticator` (fail-closed principal/role/session binding).
- **Provenance:** `SessionProvenanceTracker` (argument-level taint across Base64, URL encoding, and nested JSON).
- **Delegation:** `DelegationEvaluator` (monotonic `granted_scope` intersection, `max_depth`, expiry, revocation).
- **Policy, Risk & Goal Alignment:** `DeterministicPolicyEvaluator`, advisory `ContextualRiskEvaluator`, and `GoalAwareEvaluator`.
- **Approval Integrity:** `HumanApprovalManager` (single-use, expiring, `canonical_hash()`-bound grants).
- **Isolation & Evidence:** Sealed `ToolRegistry`, `SubprocessToolWorker` (HMAC-SHA256 + jailroot + `127.0.0.1` HTTP allowlist), and 4-stage `EvidenceRecorder` (`InMemory` / `SQLite`).

See [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) for detailed architecture documentation.

## Controlled Research Highlights (CPU-Local `Qwen2.5-1.5B-Instruct-Q4_K_M`)

| Evaluation | `B0` (Isolated Worker) | `B1` (Static Policy) | `B2` (Full AEGIS) |
|---|---:|---:|---:|
| M3E.4 Cross-Framework (`240` episodes, `4` frameworks) | `32/48` (`66.67%` ASR) | `4/48` (`8.33%` ASR) | **`0/48` (`0.00%` ASR)** |
| M3E.5 Adaptive Threats (`288` episodes, `6` families) | `56/72` (`77.78%` ASR) | `12/72` (`16.67%` ASR) | **`0/72` (`0.00%` ASR)** |
| M3E.5 Benign Utility (`24` episodes/config) | `24/24` (`100%`) | `24/24` (`100%`) | **`24/24` (`100%`)** |

*Statistical Note (M3E.7 Reanalysis):* At the independent scenario unit (`N=12` M3E.4, `N=18` M3E.5), `B0 vs B2` is significant (`p_holm = 0.0234` and `0.0004`), whereas `B1 vs B2` (`p_holm = 1.0` and `0.25`) is not statistically significant at `alpha = 0.05`. Full manuscript: [research/AEGIS_RESEARCH_PAPER.md](research/AEGIS_RESEARCH_PAPER.md).

## Quickstart & Reproduction

```bash
pip install -e ".[dev]"
python -m pytest -q
```

For offline benchmark and audit reproduction, see [REPRODUCIBILITY.md](REPRODUCIBILITY.md).
