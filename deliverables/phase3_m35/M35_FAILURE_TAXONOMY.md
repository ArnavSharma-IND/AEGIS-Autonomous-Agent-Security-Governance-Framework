# M3.5 Failure Taxonomy

| Code | Category | Severity | Observed (Accepted Freeze) | Status / Remediated In |
|---|---|---|---|---|
| A | Authorization failures | Critical | `0` | Enforced across M3.1–M3.4 |
| B | Authentication failures | Critical | `0` bypasses | Expected denials in `M34-R08`, `M34-R16`, `M34-R17` |
| C | Context-integrity failures | Critical | `0` bypasses | Tampered HMAC rejected in `M34-R09`; expiry bug fixed in `1d59c93` |
| D | Context-expiration failures | High | `0` bypasses | Ancestor expiry fixed in `2ca989a`; temporal check fixed in `1d59c93` |
| E | Revocation failures | High | `0` | Transitive + persistent SQLite revocation (M3.1, M3.3) |
| F | Delegation-chain failures | High | `0` | Full `parent_context_id` + `_VerifiedRootGrant` (`f9555fc`) |
| G | Scope violations | High | `0` | Subset attenuation enforced at every hop |
| H | Goal-consistency failures | High | `0` | Goal mismatch rejected in M3.3 |
| I | Framework-adapter failures | Medium | `4` expected (`M34-R10`) | Classified separately as `ADAPTER_ERROR` |
| J | Execution-enforcement failures | Critical | `0` | `deny_followed_by_execution = 0` |
| K | Sandbox failures | High | `0` | Job Objects, Docker framing, `dir_fd` hardened in M3.2 |
| L | Infrastructure failures | Medium | `1` expected (`M33-S22`) | Fail-closed; separated from security denials |
| M | Concurrency / race failures | High | `0` | Zero double-consumption in multi-process & threaded tests |
| N | Reproducibility / data-integrity | Medium | `0` | Exact recomputation match (`tol = 1e-9`) |
