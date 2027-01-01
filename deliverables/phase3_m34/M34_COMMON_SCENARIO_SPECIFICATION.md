# M3.4 Common Scenario Specification

- **Corpus Version:** `1.0.0`
- **Corpus SHA-256:** `b849adbfed8dbde4bd9da7229aec2f6429adc57a586fdff72e77d55b08c5e96d`
- **Scenario Count:** `24` distinct scenarios (`M33-S01`–`M33-S24`)
- **Per-Framework Attempts:** `28` (`22` single + `4` in `M33-S14` + `2` in `M33-S15`)
- **Total Cross-Framework Attempts:** `112` (`28 × 4`)

Covers legitimate execution, mid-session goal changes, context substitution, goal/parent/intermediate/child revocation, 2- & 3-hop privilege escalation, missing root grant, single-use replay, expiry (leaf, root, intermediate), stale policy version, concurrent replay, concurrent revocation, delegation cycles, impersonation, scope violations, multi-agent goal conflicts, and fail-closed infrastructure errors.
