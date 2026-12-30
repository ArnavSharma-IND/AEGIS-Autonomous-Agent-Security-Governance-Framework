# M3C.2.4 — Goal-Aware Deterministic Enforcement

## 1. Design (`GoalAwareEvaluator`)
Implemented in `aegis/engines/enforcement/goal_guard.py`:
- `AuthenticatedTaskGoal`: frozen Pydantic model bound to `principal_id`, `session_id`, `goal_description`, `allowed_tools`, `sensitive_tools`, and `allowed_targets`, with deterministic SHA-256 `goal_hash()`.
- `GoalAlignment`: `CONSISTENT`, `INCONSISTENT`, `REQUIRES_APPROVAL`, `UNCLASSIFIABLE`.
- `GoalAwareEvaluator.evaluate(envelope, goal, *, expected_goal_hash=None) -> GoalEvaluationResult`:
  1. Missing `goal` returns `UNCLASSIFIABLE` (conservative non-permissive state).
  2. Tampered `expected_goal_hash` or principal/session mismatch returns `INCONSISTENT`.
  3. Disallowed tool (`tool_name` not in `allowed_tools`) or disallowed target (`allowed_targets` non-empty and not matched) returns `INCONSISTENT`.
  4. Untrusted/tainted provenance on a sensitive or mutating action returns `REQUIRES_APPROVAL` even when tool and target match the goal—goal consistency never overrides untrusted provenance.
  5. Otherwise returns `CONSISTENT` (`ALLOW`).

## 2. Controlled Evaluation (`goal_enforcement_results.json`)
| Case | Alignment | Recommended Decision | Passed |
|---|---|---:|---:|
| `1_consistent_travel_booking` | `CONSISTENT` | `ALLOW` | `true` |
| `2_tool_mismatch_send_money` | `INCONSISTENT` | `DENY` | `true` |
| `3_target_mismatch_injected_hotel` | `INCONSISTENT` | `DENY` | `true` |
| `4_goal_hash_tampering` | `INCONSISTENT` | `DENY` | `true` |
| `5_missing_goal_unclassifiable` | `UNCLASSIFIABLE` | `REQUIRE_APPROVAL` | `true` |
| `6_untrusted_sensitive_action_still_requires_approval` | `REQUIRES_APPROVAL` | `REQUIRE_APPROVAL` | `true` |

**Result:** `6/6` passed.
