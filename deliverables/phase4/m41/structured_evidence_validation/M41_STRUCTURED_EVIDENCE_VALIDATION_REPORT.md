# AEGIS M4.1 Final Structured Evidence Validation Report

## Scope
Closed the remaining schema-validation gap in `classify_docker_egress_payload()` without modifying the UDP DNS probe, F1 (Popen ownership), or F3 (Docker worker auth):
- Added `_validate_egress_entry()` performing strict, non-coercing validation (rejecting `bool` where `int` is required).
- For `dns_udp`, requires:
  - `destination == "1.1.1.1"` (`str`)
  - `protocol == "UDP"` (`str`)
  - `port == 53` (`int`, not `bool`)
  - `outcome` in `ACCEPTED_DNS_UDP_ISOLATION_OUTCOMES`
  - `errno` (`int`, not `bool`)
  - `errno_name` (non-empty `str`, equal to `outcome`)
  - `exc_class` (non-empty `str`)
  - `message` (non-empty `str`)
- For `tcp`, requires:
  - `outcome` in `ACCEPTED_TCP_ISOLATION_OUTCOMES`
  - `errno` (`int`, not `bool`)
  - `errno_name` (non-empty `str`, equal to `outcome`)
  - `exc_class` (non-empty `str`)
  - `message` (non-empty `str`)
- Missing, null, malformed, wrong-typed, or contradictory fields all fail closed.

## Regression Tests (`tests/integration/test_m41_linux_docker.py`)
- Minimal two-outcome payload (`{"tcp": {"outcome": ...}, "dns_udp": {"outcome": ...}}`) fails.
- Missing or wrong `destination`, `protocol`, or `port` (including `"53"` and `True`) fails.
- Missing, null, or wrong-typed `errno` (`None`, `"101"`, `True`) fails.
- Inconsistent `outcome` vs `errno_name` fails for both `tcp` and `dns_udp`.
- Empty `exc_class` or `message` fails.
- Fully valid structured payload passes.
- All previously rejected outcomes (`CONNECTED`, `RESPONSE_RECEIVED`, `EAI_NONAME`, `EAI_AGAIN`, `ECONNREFUSED`, `TIMEOUT`, `OS_ERROR`, `UNEXPECTED_ERROR`) remain rejected.

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 19.48s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker execution awaits the next authorized Ubuntu CI run.

## Governance
- Previous commits preserved without amendment.
- Not pushed.
- M4.2 not started.
