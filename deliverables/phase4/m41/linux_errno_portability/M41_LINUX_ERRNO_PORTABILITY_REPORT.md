# AEGIS M4.1 Container/Host Errno Portability Report

## Scope
Replaced host-derived Python `errno` lookup in `_validate_egress_entry()` with an explicit, documented Linux container `errno` mapping matching `python:3.12-slim` (`asm-generic/errno-base.h` and `asm-generic/errno.h`):

```python
LINUX_CONTAINER_ERRNO_CODES: dict[str, int] = {
    "EPERM": 1,
    "EACCES": 13,
    "ENETUNREACH": 101,
    "EHOSTUNREACH": 113,
}
```

Windows/macOS numeric `errno` codes differ from Linux (e.g., `ENETUNREACH` is `101` on Linux vs `10051` on Windows). Validating container-emitted JSON against the explicit Linux table prevents false rejections when auditing Linux CI reports from non-Linux hosts and prevents accepting host-only codes.

## Preserved Validations
- Outcome allowlist (`ACCEPTED_TCP_ISOLATION_OUTCOMES`, `ACCEPTED_DNS_UDP_ISOLATION_OUTCOMES`)
- `errno_name == outcome`
- Numeric `errno == LINUX_CONTAINER_ERRNO_CODES[errno_name]`
- Strict field types (rejects `bool`, `None`, strings)
- UDP `destination == "1.1.1.1"`, `protocol == "UDP"`, `port == 53`
- Non-empty `exc_class` and `message`
- F1 (Popen ownership), F3 (Docker worker auth), and the direct UDP DNS probe untouched.

## Regression Tests (`tests/integration/test_m41_linux_docker.py`)
- Valid Linux `errno` values (`EPERM=1`, `EACCES=13`, `ENETUNREACH=101`, `EHOSTUNREACH=113`) pass on every host.
- Wrong Linux numeric values (`ENETUNREACH`+`13`, `EHOSTUNREACH`+`1`, `999999`) fail for both `tcp` and `dns_udp`.
- Windows `ENETUNREACH` value (`10051`) is rejected as not matching the Linux container namespace.
- Unknown errno names (`UNKNOWN_ERR`), `bool`, `None`, and strings all fail.

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 18.18s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker execution awaits the next authorized Ubuntu CI run.

## Governance
- Previous commits preserved without amendment.
- Not pushed.
- M4.2 not started.
