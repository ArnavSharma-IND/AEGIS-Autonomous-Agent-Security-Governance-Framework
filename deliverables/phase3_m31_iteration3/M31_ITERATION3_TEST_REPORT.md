# M3.1 Iteration 3 — Test Report

| Command | Exit Code | Result |
|---|---:|---|
| `drawerrr_venv\Scripts\python.exe -m pytest <12 modules incl. test_m31_authority_service.py & test_m31_multiprocess_replay.py> -q` | `0` | **153 passed, 1 skipped** (`WinError 1314`) in `9.31s` |
| `python -m mypy aegis\authority_service` | `0` | **Success: no issues found in 6 source files** |
| `drawerrr_venv\Scripts\python.exe -m ruff check aegis\authority_service\server.py tests\integration\test_m31_authority_service.py --statistics` | `1` | **28 style findings** (`26 E501`, `1 SIM102`, `1 SIM105`) |

All Phase 1 and Phase 2 baseline artifacts remain untouched.
