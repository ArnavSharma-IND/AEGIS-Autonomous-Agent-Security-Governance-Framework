# AEGIS M4.1 Final DNS Classification Refinement Report

## Scope
Narrowly scoped refinement addressing the DNS `socket.gaierror` qualification from independent review:
- Preserve exact `socket.gaierror` code name (e.g., `EAI_AGAIN`, `EAI_NONAME`, `EAI_FAIL`, `EAI_SYSTEM`), numeric `errno`, `exc_class`, and `message`.
- Restrict `ACCEPTED_DNS_ISOLATION_OUTCOMES` to specific expected codes under Docker `--network none` rather than accepting every `gaierror` as `DNS_FAILURE`.
- Keep TCP allowlist unchanged (`ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM`).
- Preserve all accepted F1 (Popen ownership) and F3 (Docker worker auth) fixes untouched.

## Expected `getaddrinfo()` Behavior Inside Docker `--network none`
On Linux (`python:3.12-slim`, Debian/glibc) inside Docker `--network none`, there is only loopback (`lo`) and no route to any external nameserver:
- **`EAI_AGAIN`** (*Temporary failure in name resolution*): glibc cannot reach the configured nameserver (`ENETUNREACH` on the resolver socket). **Accepted.**
- **`EAI_NONAME`** (*Name or service not known*): resolver cannot resolve due to missing/unreachable nameserver configuration. **Accepted.**
- **`ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM`**: direct network-unreachable/policy-denied `OSError`. **Accepted.**
- **`EAI_FAIL`, `EAI_SYSTEM`, `EAI_MEMORY`, `EAI_BADFLAGS`, unknown `DNS_GAIERROR`, generic `DNS_FAILURE`, `TIMEOUT`, `ECONNREFUSED`, `RESOLVED`, `OS_ERROR`, `UNEXPECTED_ERROR`**: **Rejected** (not accepted as proof of network isolation).

## Changes Made
- `aegis/evaluation/m4/m41/runtime_probes.py`:
  - Mapped `socket.gaierror.errno` to exact `EAI_*` names via `_GAI_NAMES` (cross-platform via `getattr(socket, name, None)`).
  - Preserved `outcome`, `errno`, `errno_name`, `exc_class`, and `message`.
  - Updated `ACCEPTED_DNS_ISOLATION_OUTCOMES` to `{"EAI_AGAIN", "EAI_NONAME", "ENETUNREACH", "EHOSTUNREACH", "EACCES", "EPERM"}`.
- `tests/integration/test_m41_linux_docker.py`:
  - Expanded `test_docker_egress_classification_distinguishes_all_outcomes()` to test accepted DNS codes (`EAI_AGAIN`, `EAI_NONAME`, and network-unreachable `OSError` codes), rejected DNS codes (`RESOLVED`, `DNS_FAILURE`, `DNS_GAIERROR`, `EAI_FAIL`, `EAI_SYSTEM`, `EAI_MEMORY`, `EAI_BADFLAGS`, `ECONNREFUSED`, `TIMEOUT`, `OS_ERROR`, `UNEXPECTED_ERROR`), malformed payload structure, and preservation of diagnostic fields (`errno`, `errno_name`, `exc_class`, `message`).

## Local Validation Results (Windows Host)
- **pytest:** `207 passed, 3 skipped in 14.58s`
- **mypy:** `Success: no issues found in 126 source files`
- **ruff:** `All checks passed!`
- Live Linux/Docker verification awaits the next authorized Ubuntu CI run.

## Governance
- Previous commits preserved without amendment.
- Not pushed.
- M4.2 not started.
