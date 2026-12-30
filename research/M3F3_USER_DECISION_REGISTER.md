# AEGIS M3F.3 — User Decision Register

**Date:** 2026-12-21  
**Status:** No license created, no `git init` executed, no remote Git operations performed.

---

## 1. License Selection Comparison

| Option | Summary & Terms | Dependency Compatibility | Legal / Project Notes |
|---|---|---|---|
| **Apache-2.0 (Recommended)** | Permissive license with explicit patent grant, notice preservation, and contributor protection. | Compatible with all `MIT` / `Apache-2.0` / `BSD` dependencies in `pyproject.toml`. | Preferred for security/research frameworks; requires adding `LICENSE` and optional notice headers. |
| **MIT** | Minimal permissive license; short and widely adopted. | Compatible with all `MIT` / `Apache-2.0` / `BSD` dependencies in `pyproject.toml`. | No explicit patent grant clause (unlike Apache-2.0). |
| **All Rights Reserved / Research-Only** | Prohibits redistribution/commercial use without explicit permission. | Compatible for proprietary/restricted release. | Prevents open-source reuse/forks; `CITATION.cff` / `CONTRIBUTING.md` should be updated if chosen. |

---

## 2. Dedicated Git Repository Procedure
- **Verified Current State:** `C:\Users\Arnav Sharma\Desktop\AEGIS` has **no** `.git` directory and currently resolves upward to the parent user-directory repo `C:\Users\Arnav Sharma\.git` (`master`, no commits).
- **Safe Initialization Procedure (When Authorized by User):**
  1. Remove or exclude `release_staging/` so it is not committed into the repository.
  2. Run `git init -b main` specifically inside `C:\Users\Arnav Sharma\Desktop\AEGIS`.
  3. Verify `git status` excludes `.env`, `local_runtime/`, `.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, and `*.db`.
  4. Review staged files and create the initial commit only after `LICENSE` is added.

---

## 3. Unresolved Academic Citations
- Inspect `arxiv.org/abs/2406.13352`, `2503.18813`, `2302.12173`, and `2504.11703` directly in a browser (with Chrome remote debugging enabled or manually) before replacing the `4` `[REFERENCE VERIFICATION REQUIRED]` placeholders in `research/AEGIS_RESEARCH_PAPER.md`.
