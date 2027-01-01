# AEGIS M4.1 Final Errno Consistency Correction Report

## Scope
Closed the remaining numeric `errno`-to-`errno_name` validation gap in `_validate_egress_entry()` without modifying F1, F3, or the direct UDP DNS probe:
- Imported Python's `errno` module (`import errno as _errno`).
- Added validation requiring `expected_errno = getattr(_errno, err_name, None)` to be an `int` and `err_no == expected_errno`.
- Applied to both `tcp` and `dns_udp` entries.
- Rejects missing constants, unknown names, wrong numeric `errno` values, `bool`, `None`, and strings.

## Regression Tests (`tests/integration/test_m41_linux_docker.py`)
- Uses actual `errno` module constants cross-platform (`_errno_for(name)`).
- Verifies all correct numeric `errno`/`errno_name` pairs pass for both `tcp` and `dns_udp`.
- Verifies `ENETUNREACH` paired with `errno.EACCES` fails for both `tcp` and `dns_udp`.
- Verifies `EHOSTUNREACH` paired with `errno.EPERM` fails for both `tcp` and `dns_udp`.
- Verifies wrong numeric `errno` (`999999`), `bool`, `None`, and strings fail.
- All previously accepted and rejected cases remain unchanged.

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 17.45s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker execution awaits the next authorized Ubuntu CI run.

## Governance
- Previous commits preserved without amendment.
- Not pushed.
- M4.2 not started.
