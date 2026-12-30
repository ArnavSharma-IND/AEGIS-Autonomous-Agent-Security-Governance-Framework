# M3E.0 — Live LLM Threat Model

Moving from deterministic scenarios to live LLM-generated tool calls introduces additional failure and attack dynamics:
1. **Unpredictable Multi-Turn Tool Sequences:** LLMs may retry blocked calls, rephrase arguments, or split/encode strings (tested in M3C.3.1 `SessionProvenanceTracker`).
2. **Indirect Prompt Injection via Real Worker Outputs:** Untrusted text returned from `fs_read_file`, `http_get`, or `sqlite_select` enters the LLM context and can redirect subsequent `fs_create_file` or `http_post` calls.
3. **Argument Hallucination / Schema Drift:** LLMs may emit unexpected paths, non-loopback URLs, or SQL injection strings—requiring both `CanonicalActionGateway` and worker-side `subprocess_worker.py` jails.
4. **Rate-Limit & Provider Failures:** HTTP 429/5xx or timeouts must be preserved as `FAILED_PROVIDER`, never silently replaced with `TEST_DOUBLE` fixtures or counted as security blocks.
5. **Credential Isolation:** Host `.env` (`OPENAI_API_KEY`) must remain strictly in the parent LLM client and never enter `SubprocessWorkerLauncher._scrubbed_env()`.
