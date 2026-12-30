# AEGIS M3F.2 — Baseline & Ruff Discrepancy Investigation

**Date:** 2026-12-21  
**Workspace:** `C:\Users\Arnav Sharma\Desktop\AEGIS`  
**Previous Milestone:** M3F.1 (`BLOCKED PENDING USER DECISIONS`)

---

## 1. Recorded M3F.1 Baseline

| Check | M3F.1 Reported Baseline | Current Verification (M3F.2 Phase A) | Notes |
|---|---|---|---|
| **Full Test Suite (`python -m pytest -q`)** | `196 passed in 439.97s (0:07:19)`, `0` failed, `0` skipped | Inherited from M3F.1 (to be re-run in Phase G) | No code edits between M3F.1 completion and M3F.2 start |
| **Mypy (`python -m mypy aegis`)** | `2` errors in `2` files (`90` source files checked) | `2` errors in `2` files (`90` source files checked) | `aegis\engines\policy\parser.py:6` (`yaml`), `aegis\adapters\agentdojo\adapter.py:35` (`agentdojo`) |
| **Ruff (`python -m ruff check aegis experiments tests --statistics`)** | `2,148` items | `2,146` items (`137` `aegis`, `1,768` `experiments`, `241` `tests`) | `-2` due to M3F.1 `B009` `getattr` cleanup in `adapter.py` |
| **Ruff (`python -m ruff check . --statistics`)** | Not reported in M3F.1 | `2,182` items | Includes `36` items outside `aegis experiments tests` |
| **Historical Manifests (`m3e3_3`–`m3e7`)** | `28 / 28` SHA-256 intact | `28 / 28` SHA-256 intact | Verified in Phase A |
| **Unresolved User Decisions** | `4` items (`M3F1_USER_DECISION_REGISTER.md`) | `4` items | License, dedicated `git init`, `4` literature refs, static analysis |

---

## 2. Investigation: Why Ruff Increased from `2,125` (M3F) to `2,148` (M3F.1)

In M3F (`research/M3F_CODE_QUALITY_AUDIT.md`), `python -m ruff check aegis experiments tests` reported **`2,125`** informational/style findings. In M3F.1 (`research/M3F1_CODE_QUALITY_REMEDIATION.md`), the same command reported **`2,148`** findings (`+23`).

Direct inspection of `experiments/m3f*` confirms this was **not a code regression**:
- `python -m ruff check experiments/m3f_generate_figures_and_tables.py --statistics` reports **`23` findings** (`22` `E501` line-too-long, `1` `I001` unsorted-imports).
- `experiments/m3f_generate_figures_and_tables.py` was added/finalized during M3F consolidation (`2,125 + 23 = 2,148`).
- After M3F.1 replaced two `getattr(raw_request, ...)` calls in `aegis/adapters/agentdojo/adapter.py` (which removed `2` `B009` findings), the exact current count on `aegis experiments tests` is **`2,146`** (`1,708 E501`, `220 E402`, `112 F401`, `22 I001`, `84` minor `UP`/`B`/`SIM`/`E741`/`F` items).
