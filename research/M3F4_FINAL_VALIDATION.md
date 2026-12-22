# AEGIS M3F.4 — Final Validation Report

**Date:** 2026-12-21  
**Source Code Modified in M3F.4:** **None** (`aegis/`, `experiments/`, `tests/` unchanged since M3F.2). Per M3F.4 Phase G, no new full `pytest` run was performed; the last verified full regression result (M3F.2) is **`196 passed in 432.67s (0:07:12)`** (`0` failed, `0` skipped) and `mypy aegis` **`0` errors across `90` files**.

---

## M3F.4 Candidate & Integrity Checks

| Check | Result | Notes |
|---|---|---|
| **Candidate Inventory & Manifest Agreement** | **PASS (`438 / 438`)** | `M3F4_RELEASE_CANDIDATE_MANIFEST.json` matches all `438` files in `release_candidate/` (`425` unchanged, `13` sanitized) with `0` hash mismatches. |
| **Excluded Local-Only Assets** | **PASS (`0` present)** | `0` `.env`, `local_runtime/`, `LICENSE`, `.git`, caches, `.db`, `.exe`, or `.gguf` files in `release_candidate/`. |
| **Required Public Files Present** | **PASS (`14 / 14` root + `aegis/` + `tests/` + `docs/`)** | All essential package, documentation, and reproducibility files verified present. |
| **Markdown Link Check** | **PASS (`7 / 7` valid)** | `0` broken relative links in `release_candidate/`. |
| **Public Exposure Scan** | **PASS** | `0` user paths, `0` real secrets (only `2` synthetic `AIza...` unit-test fixtures). |
| **Historical Manifests (`m3e3_3`–`m3e7`)** | **PASS (`28 / 28` intact)** | Zero historical files modified. |
| **Original `release_staging/` Untouched** | **PASS (`956` files)** | Preserved intact from M3F.3. |
