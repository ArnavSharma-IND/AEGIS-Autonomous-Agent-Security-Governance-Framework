# AEGIS M3F.4 — Final User Decision Gate

**Date:** 2026-12-21  
**Candidate Package Status:** **READY FOR USER REVIEW** (Technical & hygiene gates passed; publication/submission remain blocked on the 5 user decisions below).

| # | Decision Required from User | Options / Action | Consequences of Decision |
|---|---|---|---|
| **1** | **License Selection** | Choose **Apache-2.0** (recommended), **MIT**, or **All Rights Reserved / Research-Only** and create `LICENSE`. | Without `LICENSE`, AEGIS cannot be legally redistributed as open-source software; `Apache-2.0` adds an explicit patent grant, `MIT` is minimal permissive, and `Research-Only` restricts commercial reuse. |
| **2** | **Dedicated Git Repository Initialization** | Run `git init -b main` specifically inside `C:\Users\Arnav Sharma\Desktop\AEGIS` (or initialize from `release_candidate/`). | Currently `AEGIS/` resolves upward to `C:\Users\Arnav Sharma\.git`. Dedicated `git init` isolates AEGIS history and prevents accidental commits of `local_runtime/`, `.env`, `release_staging/`, or `release_candidate/`. |
| **3** | **External Primary-Source Citation Verification** | Inspect `arxiv.org/abs/2406.13352`, `2503.18813`, `2302.12173`, and `2504.11703` directly in a browser and replace the `4` `[REFERENCE VERIFICATION REQUIRED]` tags in `AEGIS_RESEARCH_PAPER.md`. | Academic submission remains **NOT READY** until all `4` placeholders are verified against primary sources; replacing them unverified would violate research integrity. |
| **4** | **Approval of Final Public File Inventory** | Review `M3F4_RELEASE_CANDIDATE_INVENTORY.md` (`438` files, `4.322 MB`) and confirm whether to keep all `32` `M3F*` audit reports or trim further to only the manuscript + core docs. | Determines the exact public repository footprint and whether internal M3F audit trails are shipped publicly. |
| **5** | **Approval to Publish Repository** | Authorize creating remote repository, pushing initial commit, or tagging `v0.1.0`. | No public exposure occurs until explicitly authorized; should only happen after Decisions 1, 2, and 4 (plus Decision 3 for academic release) are complete. |
