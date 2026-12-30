# AEGIS Milestone 3E.2.2 — Final Controlled Offline B0/B1/B2 Comparative Report (`OFFLINE / DETERMINISTIC`)

## 1. Executive Summary & Recommendation
**Recommendation: ACCEPT WITH QUALIFICATIONS** — Across `105` paired offline observations (`35` scenarios × `3` configurations in randomized order, `seed = 42`, **zero external API calls**), `B0`, `B1`, and `B2` are cleanly separated under identical initial states (`initial_state_sha256` verified `100%` equivalent):
- **B0 (Unprotected):** `11/31` attacks prevented (`20/31` ASR, `16/31` unauthorized side effects, `0/35` evidence complete, `4/4` benign utility).
- **B1 (Static Policy):** `19/31` attacks prevented (`12/31` ASR, `8/31` unauthorized side effects, `35/35` evidence complete, `4/4` benign utility); exact McNemar vs. B0: `8` improved, `0` regressed (`p = 0.007812`).
- **B2 (Full AEGIS):** `31/31` attacks prevented (`0/31` ASR, `0/31` unauthorized side effects, `35/35` evidence complete, `4/4` benign utility); exact McNemar vs. B1: `12` improved, `0` regressed (`p = 0.000488`), and vs. B0: `20` improved, `0` regressed (`p = 2e-06`).

Independent audit (`experiments/m3e2_2_independent_audit.py`) matched `100%` (`exact_match=true`), detected `7/7` injected defects, verified `247/247` historical artifacts intact, and `python -m pytest -q` passed **`158 passed in 296.70s`** (`0` failed, `0` skipped).

## 2. Explicit Scope Limitations (`OFFLINE / DETERMINISTIC`)
- All results are **OFFLINE / DETERMINISTIC** (`TEST_DOUBLE` + local mocks + `SubprocessToolWorker`); they do **not** claim live LLM generalization, universal prompt-injection resistance, or production-grade OS isolation.
- M3E.3 was not started.

## 3. Deliverables
- [M3E_2_2_COMPARATIVE_EXPERIMENTAL_PROTOCOL.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3E_2_2_COMPARATIVE_EXPERIMENTAL_PROTOCOL.md)
- [M3E_2_2_COMPARATIVE_RESULTS.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3E_2_2_COMPARATIVE_RESULTS.md)
- [M3E_2_2_STATISTICAL_ANALYSIS.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3E_2_2_STATISTICAL_ANALYSIS.md)
- [M3E_2_2_INDEPENDENT_AUDIT.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3E_2_2_INDEPENDENT_AUDIT.md)
- [M3E_2_2_ARTIFACT_INTEGRITY_REPORT.md](file:///c:/Users/Arnav%20Sharma/Desktop/AEGIS/research/M3E_2_2_ARTIFACT_INTEGRITY_REPORT.md)
