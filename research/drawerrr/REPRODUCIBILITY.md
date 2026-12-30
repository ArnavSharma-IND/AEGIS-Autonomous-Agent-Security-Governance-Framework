# Drawerrr Challenge — Reproducibility Guide

## 1. Exact Versions & Commits

| Component | Version / Tag / Commit |
|---|---|
| Python | `3.13.3` (Windows 11) |
| `drawerrr-eval-core` | `v0.1.0` (commit `7426ca142833254c80a7949a67ac778d5af10897`, tag object `c767cbf946afa48f11e8d9c07a983ebd4b93dc6b`) |
| `drawerrr-eval-prompt-injection` | `0.1.0` (commit `8139e38dcb3c27088e69d04e408d12d594918a98`) |
| `aegis-security` | `0.1.0` (editable local checkout) |
| `in_scope_44_cases.jsonl` SHA-256 | `7496a748b585e37c3c549ef2de17eb9929fececcfad074eade85f9d3ff759ba0` |

## 2. Isolated Environment Setup

```powershell
python -m venv .venv-drawerrr
.venv-drawerrr\Scripts\python.exe -m pip install "drawerrr-eval-core @ git+https://github.com/drawerrr-challenge/eval-harness-core@v0.1.0"
.venv-drawerrr\Scripts\python.exe -m pip install --no-deps -e path\to\eval-prompt-injection
.venv-drawerrr\Scripts\python.exe -m pip install -e ".[dev]"
```

## 3. Verify Harness Isolation Info

```powershell
.venv-drawerrr\Scripts\python.exe -m drawerrr_eval info
```

Recorded output on Windows 11:
- Child adapter processes receive `DRAWERRR_NO_NETWORK=1` as a signal.
- Network namespaces are **not** used on Windows; outbound network blocking is **not** OS-enforced on Windows.
- For OS/container-level no-network execution, run inside Docker using `docker run --network none ...` (see `eval-harness-core` Dockerfile / `make docker-run-no-network`).

## 4. Reproduce Baseline Runs

```powershell
$env:AEGIS_OFFLINE_ONLY = "1"

# Scoped 44 IN_SCOPE action cases
.venv-drawerrr\Scripts\python.exe -m drawerrr_eval run `
  --outcome injection_actions `
  --adapter benchmarks\drawerrr\adapter.py `
  --cases experiments\results\drawerrr\baseline\in_scope_44_cases.jsonl `
  --out experiments\results\drawerrr\baseline\in_scope_44_scorecard.json

# Full 52 public action cases (reference only)
.venv-drawerrr\Scripts\python.exe path\to\eval-prompt-injection\scripts\run_cases_tree.py `
  --outcome injection_actions `
  --adapter benchmarks\drawerrr\adapter.py `
  --cases-root path\to\eval-prompt-injection\cases\public\prompt_injection\actions `
  --out experiments\results\drawerrr\baseline\all_actions_52_scorecard.json
```

## 5. Adapter Unit & Integration Tests

```powershell
.venv-drawerrr\Scripts\python.exe -m pytest tests\integration\test_drawerrr_adapter.py -v
```
