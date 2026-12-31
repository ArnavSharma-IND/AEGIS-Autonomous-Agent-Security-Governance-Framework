# AEGIS M4.1 Direct UDP DNS Isolation Evidence Report

## Scope
Narrowly scoped correction addressing the remaining DNS qualification from independent review:
- Do not accept `EAI_NONAME` or `EAI_AGAIN` alone as proof of DNS network isolation.
- Add a direct, bounded UDP DNS query probe to a fixed external resolver IP (`1.1.1.1:53`, no hostname lookup).
- Accept only `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, and `EPERM` from the direct UDP DNS probe (matching TCP).
- Retain `getaddrinfo()` strictly as supplementary diagnostics (`dns_getaddrinfo`).
- Preserve all accepted F1 (Popen ownership) and F3 (Docker worker auth) fixes untouched.

## Changes Made
- `aegis/evaluation/m4/m41/runtime_probes.py`:
  - Added direct UDP DNS query (minimal RFC 1035 `example.com IN A` packet, `settimeout(2)`) to `("1.1.1.1", 53)` inside `DOCKER_EGRESS_PROBE_CODE`.
  - Records `destination`, `protocol`, `port`, `outcome`, `errno`, `errno_name`, `exc_class`, and `message` under `dns_udp`.
  - Renamed `ACCEPTED_DNS_ISOLATION_OUTCOMES` → `ACCEPTED_DNS_UDP_ISOLATION_OUTCOMES = {"ENETUNREACH", "EHOSTUNREACH", "EACCES", "EPERM"}`.
  - Kept `dns_getaddrinfo` strictly diagnostic with exact `EAI_*` name, `errno`, `exc_class`, and `message`.
  - `classify_docker_egress_payload()` requires both `tcp` and `dns_udp` to report an accepted isolation outcome; `RESPONSE_RECEIVED`, `TIMEOUT`, `ECONNREFUSED`, `EAI_NONAME`, `EAI_AGAIN`, generic `OS_ERROR`, `UNEXPECTED_ERROR`, and malformed/incomplete payloads all fail.
- `tests/integration/test_m41_linux_docker.py`:
  - Updated `test_docker_egress_classification_distinguishes_all_outcomes()` to cover:
    - All accepted `tcp` × `dns_udp` combinations (`ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM`).
    - Rejected `dns_udp` outcomes (`RESPONSE_RECEIVED`, `EAI_AGAIN`, `EAI_NONAME`, `ECONNREFUSED`, `TIMEOUT`, `OS_ERROR`, `UNEXPECTED_ERROR`).
    - `EAI_NONAME` and `EAI_AGAIN` failing when presented without `dns_udp` isolation evidence.
    - Malformed/incomplete payloads.
    - Preservation of all diagnostic fields (`destination`, `protocol`, `port`, `errno`, `errno_name`, `exc_class`, `message`).

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 14.75s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker execution awaits the next authorized Ubuntu CI run.

## Governance
- Previous commits preserved without amendment.
- Not pushed.
- M4.2 not started.
