# AEGIS M3F.8 — Final Release Audit (`release_candidate_m3f7/`)

**Date:** 2026-12-21  
**Authoritative Release Source:** `release_candidate_m3f7/` (`439` files)

---

## 1. Phase A — Regression & Static Analysis (Authoritative Workspace)
- **Full Pytest Suite (`python -m pytest -q`):** **`196 passed in 355.28s (0:05:55)`**, `0` failed, `0` skipped.
- **Mypy (`python -m mypy aegis`):** **`Success: no issues found in 90 source files`** (`0` errors).
- **Ruff (`python -m ruff check aegis experiments tests --statistics`):** **`2,142`** pre-existing style/historical items (`1,708 E501`, `220 E402`, `110 F401`, `22 I001`, `82` minor `UP`/`B`/`SIM`/`E741`/`F` items) — **`0` newly introduced issues** (identical to M3F.2).

## 2. Phase B — Candidate & Historical Manifest Integrity
- **`release_candidate_m3f7/` (`M3F7_RELEASE_CANDIDATE_MANIFEST.json`):** **`439 / 439` files** verified, **`0` SHA-256 mismatches**, `0` unexpected additions/removals.
- **Frozen M3F.6 `release_candidate/` (`M3F5_RELEASE_CANDIDATE_MANIFEST.json`):** **`439 / 439` files** untouched (`0` mismatches).
- **Historical Manifests (`m3e3_3`–`m3e7`):** **`28 / 28` entries intact**.
- **MIT `LICENSE`:** `Copyright (c) 2026 Arnav Sharma`, byte-identical across root and `release_candidate_m3f7/`.

## 3. Phase C — Public Repository Hygiene (`release_candidate_m3f7/`)
- **Secrets / Credentials:** `0` real secrets (only synthetic `AIza...` dummy fixtures in `tests/integration/agentdojo/test_m3c2_2_dotenv_config.py` and `test_m3c2_2_gemini_openai_compat.py`).
- **Local Absolute Paths:** `0` matches (`UserPaths: []`).
- **Excluded Assets (`.env`, `local_runtime/`, `.gguf`, `.exe`, `.db`, caches, `.git`):** `0` present (`Excluded: []`).
- **Duplicates:** `0` duplicate files (`DupGroups: 0`).
- **Markdown Links:** `7 / 7` checked relative links valid (`Broken: []`).

## 4. Remaining Technical Limitations
1. Same-process Python gateway boundary (`CanonicalActionGateway` & `ToolRegistry` share the host Python process; not kernel/VM isolation).
2. `SubprocessToolWorker` runs as the same OS user; Windows symlink escape testing is environment-limited (`WinError 1314`).
3. Single-lock `SQLiteEvidenceRepository` write serialization (`~50–66` actions/s in `DELETE` mode).
4. `M3E.4–M3E.6` genuine LLM evaluation used a single compact `1.5B` CPU-local model (`Qwen2.5-1.5B-Instruct-Q4_K_M`) with `reps=1` and small independent scenario counts (`N=12`, `N=18`), so `B1 vs B2` is not statistically significant at `alpha = 0.05`.
