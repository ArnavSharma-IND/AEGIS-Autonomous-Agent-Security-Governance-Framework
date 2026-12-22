# M3C.3.1 — ToolRegistry Integrity Remediation (E4)

## 1. Root Cause & Remediation Design (`aegis/execution/tool_registry.py`)
M3C.3 demonstrated (`E4_tool_registration_replacement`) that `ToolRegistry.register()` unconditionally overwrote existing handlers. We implemented a thread-safe, sealable lifecycle in `ToolRegistry`:
- `threading.RLock` synchronizing `register()`, `seal()`, `known_tools()`, `integrity_events()`, and `_validate_authorized()`.
- **Duplicate Guard:** `register(name, handler, *, allow_replace=False)` rejects duplicate tool names with `ExecutionBoundaryError` unless `allow_replace=True` is explicitly passed before sealing.
- **Sealing & Immutable Snapshot:** `seal()` creates a `types.MappingProxyType` snapshot (`_sealed_handlers`) used for all subsequent lookups and rejects any further `register()` calls (even with `allow_replace=True`) with `ExecutionBoundaryError`.
- **Audit Trail:** `RegistryIntegrityEvent` records `REGISTERED`, `REPLACED`, `DUPLICATE_REJECTED`, `SEALED`, and `MUTATION_REJECTED_SEALED`.

## 2. Registry Security Test Results (`registry_integrity_results.json`)
All **10/10** tests passed, including duplicate rejection, post-seal registration/replacement rejection, unknown tool `ToolNotFoundError`, 4-thread concurrent registration/lookup, integrity event logging, and `_sealed_handlers` isolation even if `_tools` is mutated directly.

## 3. Process Isolation Threat Model
An in-process Python lock and `MappingProxyType` prevent accidental or API-level handler replacement, **not** arbitrary malicious Python code executing with unrestricted memory access in the same OS process. Stronger isolation requires a separate OS process, container, or RPC execution boundary.
