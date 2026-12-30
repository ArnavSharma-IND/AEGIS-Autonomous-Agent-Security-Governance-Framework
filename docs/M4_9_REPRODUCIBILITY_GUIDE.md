# AEGIS M4.9 — Reproducibility Guide

**Target Release:** `release_candidate_m4_final/`  
**License:** MIT (`Copyright (c) 2026 Arnav Sharma`)

---

## 1. Environment & Supported Versions

- **Python:** `>=3.12` (verified on Python `3.13.3` on Windows 11).
- **Core Dependencies (`pyproject.toml`):** `pydantic>=2.7.0,<3.0.0`, `pyyaml>=6.0.0,<7.0.0`, `python-dotenv>=1.0.0,<2.0.0`, plus FastAPI/Starlette/Uvicorn for the Control Center (`requirements.txt`).
- **Dev/Testing Dependencies:** `pytest>=8.0.0,<9.0.0`, `pytest-asyncio>=0.23.0,<1.0.0`, `ruff>=0.4.0`, `mypy`.
- **Optional Framework Adapters:** `langgraph>=0.2.0,<2.0.0`, `langchain-core>=0.3.0,<2.0.0`, `crewai>=0.80.0,<2.0.0`, `autogen-agentchat>=0.4.0,<1.0.0`, `autogen-core>=0.4.0,<1.0.0`.
- **Optional External Benchmark:** `agentdojo==0.1.35`.

---

## 2. Offline Installation & Configuration

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

1. Copy `.env.example` to `.env` only if configuring an optional LLM endpoint; keep `AEGIS_OFFLINE_ONLY=1` for offline reproduction.
2. Local SQLite evidence storage (`local_runtime/aegis_demo_evidence.db`) is created automatically on demand when running the Control Center demonstration runner (`python -m aegis.control_center.demo_runner`); release candidates intentionally omit runtime `.db` files and `.env` secrets.

---

## 3. Verification & Test Commands

```bash
# Full regression suite
python -m pytest -q

# Targeted security, Control Center, and cross-framework suites
python -m pytest tests/integration/test_m4_8_adversarial_audit.py tests/integration/test_m4_control_center.py tests/integration/test_m4_2_e2e_integration.py tests/integration/test_m4_5_file_inspection.py tests/integration/test_m4_6_analytics.py tests/security/ tests/cross_framework/ -q

# Static typing & linting
python -m mypy aegis
python -m ruff check aegis experiments tests --statistics
```

---

## 4. Framework, Local LLM & Benchmark Reproduction

- **Framework Integration Setup:** `aegis/adapters/` integrates `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter` via `CanonicalActionGateway`. Verified by `tests/cross_framework/`.
- **CPU-Only Local LLM Setup:** M3E.3–M3E.5 used `llama.cpp` CPU-only (`n_gpu_layers=0`, `127.0.0.1` loopback, `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf`, 2048 context). Model weights and binaries are excluded from the release candidate due to size and third-party licensing.
- **Historical Benchmark Reproduction:** Preserved manifests and scripts live under `experiments/` and `research/`. See `REPRODUCIBILITY.md` for SHA-256 verification against `experiments/results/` manifests.

---

## 5. Control Center, File Inspection & Analytics Startup

```bash
python -m aegis.control_center.app
```

Open `http://127.0.0.1:8765/` in a local browser. See `docs/M4_9_USER_DEMONSTRATION_GUIDE.md` for the 12-step walkthrough.

---

## 6. Environment-Specific Untested Items

- **Automated Chrome DOM rendering:** `DevToolsActivePort` was unavailable in the audit environment; DOM escaping is verified via static and `TestClient` tests.
- **Windows symlink boundary tests:** Unprivileged symlink creation raises `WinError 1314` on Windows without Developer Mode/elevation.
- **No external API calls or model downloads** were executed during M4.8/M4.9 verification.
