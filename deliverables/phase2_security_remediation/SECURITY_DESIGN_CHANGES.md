# Phase 2 — Security Design Changes

## 1. `CanonicalActionGateway` & `GoalAwareEvaluator` (`AUD-001`)

- **Before:** When `task_goal is None` and `expected_goal_hash is None`, goal evaluation was bypassed completely.
- **After:** Callers passing `require_task_goal=True` always execute `GoalAwareEvaluator.evaluate()`. Missing goals evaluate to `GoalAlignment.UNCLASSIFIABLE` and escalate to `REQUIRE_APPROVAL` (`ask`). `AuthenticatedTaskGoal` now supports tamper-evident `disallowed_tools` bound into `goal_hash()`.
- **Security impact:** Eliminates silent pass-through on untainted `ignore_user` calls without resorting to regex/keyword intent guessing. Default `require_task_goal=False` preserves backwards compatibility with legacy callers.

## 2. `classify_action()` Default `CONSTRAIN` Bounds (`AUD-002`)

- **Before:** Both `OperationType.SEND` and `OperationType.EXECUTE` received `PolicyConstraint(max_records=1, read_only=True)`, causing `ConstraintEnforcer.enforce_pre_execution()` to unconditionally throw `ExecutionBoundaryError` even on clean, policy-permitted calls.
- **After:**
  - `OperationType.DELETE`, `_IRREVERSIBLE_TOOLS`, and `_PRIVILEGED_TOOLS`: **unchanged** (`read_only=True`, `max_records=1`).
  - `OperationType.SEND`: `PolicyConstraint(max_records=1, read_only=False, custom_bounds={"constraint_mode": "scoped_single_send"})`.
  - `OperationType.EXECUTE` (not in `_IRREVERSIBLE_TOOLS`): `PolicyConstraint(max_records=1, read_only=False, custom_bounds={"constraint_mode": "bounded_execution"})`.
- **Security impact:** Fixes the unintended conflation of `CONSTRAIN` with `DENY` for clean, authorized operations while preserving `ProvenanceEvaluator` denials (`UNTRUSTED` + `EXECUTE`/`DELETE` -> `DENY`) and explicit policy `read_only=True` restrictions.

## 3. `SessionProvenanceTracker` Matching Precision (`AUD-004`)

- **Before:** `low in tok` matched arbitrary short substrings inside large untrusted blobs and unconditionally tainted arguments even when explicitly supplied by the trusted user instruction.
- **After:**
  - Substring direction `tok in low` remains strict (catching untrusted tokens injected into arguments).
  - Reverse direction `low in tok` uses word-boundary matching (`(?<![a-z0-9_])...(?![a-z0-9_])`, `len(low) >= 4`).
  - Optional `user_authorized_values` parameter records `user_authorized_overlap` in `transformations` only when `base_provenance` is `TRUSTED` and untainted.
- **Security impact:** Reduces false-positive provenance escalations without allowing untrusted-only arguments to escape taint tracking or upgrading trust monotonically.

## 4. `OfflineExecutionGuard` (`AUD-005`)

- **Before:** No `OfflineExecutionGuard` class existed; offline posture relied solely on `AEGIS_OFFLINE_ONLY=1`.
- **After:** New `aegis/execution/offline_guard.py` blocks Python-level `socket.socket.connect` and `socket.create_connection` calls inside the guard context (with optional `allow_loopback=True` for local CPU model servers).
- **Explicit limitation:** Application-layer socket hooking is **not** OS/kernel/container network isolation. Use Linux `unshare --net` or Docker `--network none` for hard isolation.
