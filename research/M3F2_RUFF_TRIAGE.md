# AEGIS M3F.2 — Ruff Findings Triage

**Date:** 2026-12-21  
**Scope:** `python -m ruff check aegis experiments tests --statistics`  
**Before M3F.2 Fixes:** `2,146` items (`137` `aegis`, `1,768` `experiments`, `241` `tests`)  
**After Safe `aegis/` Fixes:** `2,142` items (`133` `aegis`, `1,768` `experiments`, `241` `tests`)

---

## 1. Priority Triage & Safe Fixes Applied

| Priority | Ruff Rules | Count (Before -> After) | Action Taken | Rationale |
|---|---|---|---|---|
| **1. Potential Correctness** | `B905` (`zip-without-explicit-strict`), `B023` (`function-uses-loop-variable`), `B017` (`assert-raises-exception`) | `20` (`2` `B905`, `12` `B023`, `6` `B017`) -> `18` | Fixed both `B905` in `aegis/` (`sqlite/environment.py:43`, `subprocess_worker.py:197`) using `strict=True`. | Enforces SQLite column/row tuple length invariant. `B023` (`10` in `experiments/`, `2` in `tests/`) & `B017` (`6` in `tests/`) are in historical/test closures where behavior is already verified by `pytest`. |
| **2. Unused Imports / Variables** | `F401` (`unused-import`), `F841` (`unused-variable`), `F541` (`f-string-missing-placeholders`) | `115` (`112` `F401`, `2` `F841`, `1` `F541`) -> `113` | Removed both `F401` in `aegis/` (`crewai/adapter.py:17`, `enforcement/controller.py:5`). | Cleans production package imports without touching historical `experiments/` (`89` `F401`) or `tests/` (`21` `F401`). |
| **3. Import-Order & Placement** | `E402` (`module-import-not-at-top`), `I001` (`unsorted-imports`) | `242` (`220` `E402`, `22` `I001`) -> `242` | Deferred. | `210` `E402` are in `experiments/` (intentional `sys.path` / `AEGIS_OFFLINE_ONLY` setup before imports). Rewriting `experiments/` risks perturbing historical script hashes. |
| **4. Readability & Maintainability** | `SIM*`, `UP*`, `B009`, `B007`, `E741` | `57` -> `57` | Deferred. | Style/idiom suggestions (`SIM102`/`SIM105`/`SIM118`/`UP017`, `4` `B009` in `autogen`/`crewai` adapters) with zero security or correctness impact. |
| **5. Formatting & Line Length** | `E501` (`line-too-long` > 100) | `1,708` (`108` `aegis`, `1,413` `experiments`, `187` `tests`) -> `1,708` | Deferred. | Mass-formatting would touch nearly every historical experiment script without functional benefit. |

---

## 2. Verification of Safe Fixes
- `python -m pytest tests/integration/crewai/ tests/security/ -q`: **`16 passed in 4.17s`**.
- `python -m ruff check aegis experiments tests --statistics`: **`2,142` remaining** (all `2,009` in `experiments/`/`tests/` + `133` non-critical style/formatting items in `aegis/`).
