# AEGIS M3F.3 — Public Release Hygiene & Internal Audit Review

**Date:** 2026-12-21  
**Scope:** All `research/M3F*.md` reports and `research/AEGIS_RESEARCH_PAPER.md`

---

## 1. Hygiene Scan Summary
- **Real Secrets / API Keys:** `0` across all `research/` files.
- **Internal Execution Logs / Task IDs:** `0` Antigravity task/conversation IDs exposed.
- **Local Windows Paths (`C:\Users\Arnav Sharma...` / `C:/Users/Arnav Sharma...`):** Found in `11` M3F/M3F.1/M3F.2/M3F.3 audit reports (workspace root path and Chrome profile path); `0` in `research/AEGIS_RESEARCH_PAPER.md`, `research/tables/`, or `docs/`.
- **Reproducibility Details Preserved:** All model parameters (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`, `n_gpu_layers=0`, `ctx_size=2048`), M3E.7 statistical corrections, `28/28` SHA-256 manifest checks, and limitations remain intact.

---

## 2. Classification of `research/M3F*.md` Files

| Classification | Files | Action for `release_staging/` |
|---|---|---|
| **1. Public-ready** | `M3F_RESEARCH_INVENTORY.md`, `M3F_RESEARCH_POSITIONING_AND_NOVELTY.md`, `M3F_CODE_QUALITY_AUDIT.md`, `M3F_FINAL_VALIDATION_REPORT.md`, `M3F1_CODE_QUALITY_REMEDIATION.md`, `M3F1_INDEPENDENT_RESEARCH_AUDIT.md`, `M3F1_LITERATURE_VERIFICATION_REGISTER.md`, `M3F1_RELEASE_SECURITY_REASSESSMENT.md`, `M3F1_REPRODUCIBILITY_AUDIT.md`, `M3F2_CONSISTENCY_AUDIT.md`, `M3F2_MANUSCRIPT_REVIEW.md`, `M3F2_MYPY_REVIEW.md`, `M3F2_RUFF_TRIAGE.md`, `M3F3_MANUSCRIPT_CITATION_AUDIT.md` | Copied verbatim to `release_staging/research/` |
| **2. Public-ready after redaction** | `M3F_RELEASE_READINESS_REPORT.md`, `M3F_FINAL_SECURITY_AUDIT.md`, `M3F1_BASELINE_AND_REPOSITORY_AUDIT.md`, `M3F1_FINAL_VALIDATION_REPORT.md`, `M3F1_USER_DECISION_REGISTER.md`, `M3F1_FINAL_RELEASE_DECISION.md`, `M3F2_BASELINE.md`, `M3F2_FINAL_VALIDATION.md`, `M3F2_READINESS_DECISION.md`, `M3F2_REFERENCE_VERIFICATION_REPORT.md`, `M3F3_REFERENCE_VERIFICATION_REPORT.md`, `M3F3_PUBLIC_RELEASE_HYGIENE.md`, `M3F3_RELEASE_FILE_INVENTORY.md`, `M3F3_USER_DECISION_REGISTER.md`, `M3F3_FINAL_VALIDATION.md`, `M3F3_FINAL_READINESS_DECISION.md` | Copied to `release_staging/research/` with local Windows paths replaced by `<AEGIS_ROOT>`, `<CHROME_USER_DATA>`, `<USER_HOME>` (originals in `research/` left untouched) |
| **3. Internal research evidence** | Historical milestone logs (`research/M3A_*`–`M3E_*`, `LIMITATIONS.md`) | Preserved in `research/` as historical audit evidence; not altered |
| **4. Exclude from public release** | `.env`, `local_runtime/` (models & `llama.cpp` binaries), `.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, `*.db`, `sandbox_workspace/` | Excluded from `release_staging/` |
