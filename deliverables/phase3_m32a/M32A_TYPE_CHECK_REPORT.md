# AEGIS M3.2a — Type Check Report

| Command | Before | After | Exit Code |
|---|---|---|---:|
| `python -m mypy aegis\execution\offline_guard.py` | 1 error (`[assignment]` line 96) | **Success: no issues found in 1 source file** | `0` |
| `python -m mypy aegis` | 1 error in 1 file (102/108 checked) | **Success: no issues found in 108 source files** | `0` |
| `drawerrr_venv\Scripts\python.exe -m ruff check aegis\execution\offline_guard.py --statistics` | 1 `UP037` quoted-annotation | 1 `UP037` quoted-annotation (pre-existing) | `1` |
