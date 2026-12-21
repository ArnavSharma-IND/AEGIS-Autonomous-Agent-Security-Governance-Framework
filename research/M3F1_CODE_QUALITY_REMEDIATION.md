# AEGIS M3F.1 — Code Quality Remediation

## 1. Ruff Categorization (`python -m ruff check aegis experiments tests --statistics`)
- **Total:** `2,148` items across `aegis/`, `experiments/`, `tests/` (`1,708` `E501` line-too-long, `220` `E402` module-import-not-at-top, `112` `F401` unused-import, `22` `I001` unsorted-imports, `86` minor `UP`/`B`/`SIM`/`E741` items).
- **Action Taken:** Per M3F.1 rules, no repo-wide formatter was run so historical experiment scripts remain untouched.

## 2. Mypy Remediation (`python -m mypy aegis`, `90` files)
- **Before:** `6` errors in `3` files (`controller.py` L85/92/99, `agentdojo/adapter.py` L35/71, `policy/parser.py` L6).
- **Safe Fixes Applied:**
  1. `aegis/engines/enforcement/controller.py` L81: Added explicit `: EnforcementDecisionType` annotation on `effective_decision` (eliminated 3 Literal-narrowing errors with zero runtime change).
  2. `aegis/adapters/agentdojo/adapter.py` L64–66: Added `raw_args: object` and replaced `getattr(raw_request, ...)` with direct attribute access (eliminated `raw_args` assignment error).
- **After:** `2` errors in `2` files (`yaml` missing stub in `aegis/engines/policy/parser.py:6` and `agentdojo` missing stub in `aegis/adapters/agentdojo/adapter.py:35`) — left unsuppressed and documented.
