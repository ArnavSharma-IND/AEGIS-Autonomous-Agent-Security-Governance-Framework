# AEGIS M3F.1 — User Decision Register

The following decisions require explicit user authorization before public release or venue submission:

1. **Project License Selection (`LICENSE_REVIEW.md`):**
   - Options: **Apache-2.0** (recommended; explicit patent grant), **MIT** (minimal permissive), or **All Rights Reserved / Research-Only**.
   - Core & optional dependencies use permissive `MIT` / `Apache-2.0` / `BSD` licenses. No `LICENSE` file has been created.
2. **Dedicated Git Repository Initialization (`M3F1_BASELINE_AND_REPOSITORY_AUDIT.md`):**
   - `AEGIS/` currently has no `.git` folder and resolves upward to `C:\Users\Arnav Sharma\.git`.
   - Recommended action: run `git init` specifically inside `C:\Users\Arnav Sharma\Desktop\AEGIS`, verify `git status` excludes `local_runtime/` and `.env`, and create an initial commit on `main`.
3. **External Literature Verification (`M3F1_LITERATURE_VERIFICATION_REGISTER.md`):**
   - Resolve the `4` `[REFERENCE VERIFICATION REQUIRED]` items in `research/AEGIS_RESEARCH_PAPER.md` prior to academic submission.
4. **Remaining Static Analysis Items (`M3F1_CODE_QUALITY_REMEDIATION.md`):**
   - Decide whether to add `types-PyYAML` / `ignore_missing_imports` for `yaml` & `agentdojo` (`2` mypy errors) and whether to run a formatting pass (`2,148` ruff style items) after M3F.1.
