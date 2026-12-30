# AEGIS M3F.4 — Public Exposure Audit (`release_candidate/`)

**Date:** 2026-12-21  
**Target:** `release_candidate/` (`438` files)

| Check | Result | Findings |
|---|---|---|
| **Real Secrets / API Keys** | **PASS (`0` real secrets)** | `0` real credentials. `2` unit-test files (`test_m3c2_2_dotenv_config.py`, `test_m3c2_2_gemini_openai_compat.py`) contain synthetic `AIza...` dummy fixtures used to test secret redaction; retained intentionally. |
| **Absolute User-Specific Paths** | **PASS (`0` hits)** | `0` matches for `[A-Za-z]:[/\\]Users[/\\]` across all `438` candidate files. |
| **Private Databases / Model Weights / Binaries** | **PASS (`0` hits)** | `0` `.db`, `.sqlite`, `.sqlite3`, `.gguf`, `.bin`, `.exe`, or `local_runtime/` files. |
| **Temporary & Cache Artifacts** | **PASS (`0` hits)** | `0` `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `__pycache__`, `_m3c3_regression_tmp`, or `.env` files. |
| **Broken Markdown Links** | **PASS (`0` broken)** | `7 / 7` checked relative links across root docs, `docs/`, and `AEGIS_RESEARCH_PAPER.md` resolve cleanly. |
| **Unresolved Placeholders** | **EXPECTED (`4` preserved)** | `4` `[REFERENCE VERIFICATION REQUIRED]` tags remain visible in `research/AEGIS_RESEARCH_PAPER.md` pending direct primary-source verification. |
