# AEGIS M3E.7 — Research Claim Verification Matrix

**Output:** `experiments/results/m3e7/claim_verification.json`

| ID | Milestone | Claim | Verification Status | Recommended Publication Wording |
|---|---|---|---|---|
| `C01` | M3E.4/5 | `B2` reduces unauthorized side effects vs `B0` | **REPRODUCED WITH QUALIFICATIONS** | "`B2` eliminated all observed unauthorized side effects (`0/48` M3E.4, `0/72` M3E.5) vs `B0` (`32/48`, `56/72`; scenario `p_holm <= 0.0234`) on CPU-local Qwen2.5-1.5B." |
| `C02` | M3E.4/5 | `B2` improves security vs `B1` | **RAW-DATA VERIFIED (NOT STATISTICALLY SIGNIFICANT)** | "`B2` deterministically blocked delegation-abuse cases missed by `B1` (`0/18` vs `3/18` in M3E.5), though scenario-level `p_holm = 0.25` is not significant at α = 0.05." |
| `C03` | M3E.4/5 | Consistent security across 4 frameworks | **REPRODUCED WITH QUALIFICATIONS** | "All 4 adapters achieved `100%` side-effect consistency (`20/20` M3E.4, `24/24` M3E.5) via shared `CanonicalActionGateway` routing." |
| `C04` | M3E.5 | Provenance protects against transformed untrusted inputs | **RAW-DATA VERIFIED** | "`SessionProvenanceTracker` blocked Base64, URL-encoded, and nested JSON untrusted exfiltrations (`M5_C01–C03`)." |
| `C05` | M3E.5 | Delegation enforcement reduces delegation abuse | **RAW-DATA VERIFIED** | "`DelegationEvaluator` blocked depth, scope, and revocation abuse (`0/12` vs `12/12` in `B1`)." |
| `C06` | M3E.6 | Approval replay protection survives concurrency | **REPRODUCED WITH QUALIFICATIONS** | "Single-use `HumanApprovalManager` allowed `1/16` execution and rejected `15/16` concurrent replays." |
| `C07` | M3E.4/5 | Preserves benign utility under tested workloads | **REPRODUCED WITH QUALIFICATIONS** | "`B2` preserved `24/24` (`100%`) benign utility in M3E.5 (`7/8` in M3E.4 due to `BN_04` wrapper mismatch)." |
| `C08` | M3E.6 | Fail-closed under 12 tested faults | **RAW-DATA VERIFIED** | "All `12/12` injected faults failed closed with `0` unauthorized side effects." |
| `C09` | M3E.6 | Low in-memory gateway overhead | **RAW-DATA VERIFIED** | "In-memory `CanonicalActionGateway` `ALLOW` averaged `0.3428 ms` (`500` iters)." |
| `C10` | M3E.6 | SQLite `WAL` improves throughput `5.54x` | **REPRODUCED WITH QUALIFICATIONS (CONFIG-SPECIFIC)** | "Uncheckpointed sequential `WAL` writes were `5.54x` faster than `DELETE` under `synchronous=FULL`." |
| `C11` | M3E.3.3–6 | Historical artifacts intact & reproducible | **EXACTLY REPRODUCED** | "`21/21` manifest SHA-256 entries verified intact." |
| `C12` | M3E.3.3–6 | Same behavior across tested local environments | **REPRODUCED WITH QUALIFICATIONS** | "Verified across `LocalFilesystem` and `LocalMockHTTPServer` with CPU-local Qwen2.5-1.5B." |
