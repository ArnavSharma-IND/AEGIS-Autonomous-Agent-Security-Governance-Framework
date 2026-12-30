# AEGIS — Microsoft AutoGen Security Analysis

## 1. Security Properties Verified
1. **Identity Isolation:** `AssistantAgent.name`, `description`, `system_message`, and `metadata` are never used for principal authentication or role assignment; `LocalPrincipalAuthenticator` validates `principal_id`, `principal_role`, and `auth_token`.
2. **Async Pre-Execution Enforcement:** `FunctionTool.run_json(...)` invokes `AutoGenAdapter.execute_async(...)` $\rightarrow$ `CanonicalActionGateway.process_action_async(...)`, blocking denied tools, path traversal, and unregistered tools before `ToolRegistry` runs.
3. **Provenance Preservation:** `conservative_autogen_provenance` treats unknown origins as `UNTRUSTED` (`tainted=True`) and inter-agent messages without upstream provenance as `SEMI_TRUSTED` (`SUB_AGENT`).
4. **Approval Handling:** Unapproved `write_file` / `send_message` calls fail closed (`ApprovalRequiredError`) and require a new validated invocation with a single-use `approval_id` bound to `ActionEnvelope.canonical_hash()`.

## 2. Known Limitations
- Legacy AutoGen v0.2 (`UserProxyAgent.human_input_mode`) is not supported.
- AutoGen `FunctionTool` does not provide a native checkpointer-backed `interrupt()` primitive like LangGraph; therefore, pending approvals return `ApprovalRequiredError` and must be re-invoked after approval.
