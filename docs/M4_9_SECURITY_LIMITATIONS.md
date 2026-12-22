# AEGIS M4.9 — Security Scope & Known Limitations

AEGIS is a **research-grade autonomous agent security and governance prototype**, not a production-certified security product. Do not claim universal security or production readiness.

---

## 1. Architectural & Isolation Limitations

1. **Shared Host Python Process:** `CanonicalActionGateway` and `ToolRegistry` execute in the host Python process rather than a kernel-level VM or hardware isolation boundary.
2. **Same-User Subprocess Worker:** The subprocess tool worker (`aegis/execution/worker/`) runs under the same OS user account with HMAC-authenticated parent-to-worker requests, not a privileged container/seccomp sandbox.
3. **Windows Symlink Restriction (`NOT TESTED`):** Unprivileged symlink creation raises `WinError 1314` on Windows; symlink/junction escape remains `NOT TESTED` in this environment.
4. **SQLite Concurrency:** `SQLiteEvidenceRepository` uses single-writer SQLite locking, which can serialize high-concurrency evidence writes.

---

## 2. Evaluation & Verification Limitations

1. **Local LLM Scale:** Genuine offline LLM experiments used a single compact CPU-only model (`Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` via `llama.cpp`, `n_gpu_layers=0`) with limited independent scenario counts.
2. **Statistical Scope:** Scenario-level benchmark comparisons do not establish statistically significant superiority of B2 over B1 across all metrics.
3. **Automated Browser DOM Check (`NOT TESTED`):** Live Chrome DevTools DOM inspection was not run in M4.8/M4.9 (`DevToolsActivePort` unavailable); UI escaping (`escHtml`) was verified via static assertions and FastAPI `TestClient` tests.
4. **Pre-Existing Lint Backlog:** `python -m ruff check aegis experiments tests --statistics` reports 2,213 pre-existing style/lint findings (primarily `E501` line length), while `mypy aegis` passes with 0 errors and `test_m4_8_adversarial_audit.py` passes `ruff check` with 0 errors.
