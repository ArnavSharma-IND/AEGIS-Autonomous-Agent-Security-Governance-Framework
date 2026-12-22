# M3C.3 — Gateway Bypass Analysis

## 1. Tested Bypass Vectors (`gateway_bypass_results.json`)
- `E1_unregistered_tool`: **Blocked** (`AuthorizationDeniedError` via `DeterministicPolicyEvaluator`).
- `E2_async_execution_bypass`: **Blocked** (`CanonicalActionGateway.process_action_async` enforces identical `DENY` short-circuit).
- `E3_forged_deny_authorized_action_dispatch`: **Blocked** (`AuthorizedAction` Pydantic validator rejects `decision=DENY` before `ActionDispatcher.dispatch()`).
- `E4_tool_registration_replacement`: **Succeeded (Finding)** — `ToolRegistry.register("read_file", rogue_handler)` overwrote the existing `read_file` handler without raising an error, allowing subsequent `ALLOW`-authorized `read_file` calls to execute `rogue_handler`.

## 2. Security Boundary & Trust Assumption
AEGIS's gateway boundary holds for all untrusted agent/tool inputs (`E1`–`E3`), **assuming the Python host process and `ToolRegistry` instance are part of the trusted computing base (TCB)**. To harden against accidental or malicious in-process handler replacement, a future remediation milestone should add a `freeze()` / `allow_overwrite=False` guard to `ToolRegistry`.
