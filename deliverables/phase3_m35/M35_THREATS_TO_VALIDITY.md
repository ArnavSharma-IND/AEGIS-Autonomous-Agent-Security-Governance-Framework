# M3.5 Threats to Validity & Experimental Limitations

- **Internal validity:** Earlier M3.4 baseline (`f2c165c`) reused decisions and `m34_final_acceptance` (`2e6f856`) had a `model_copy` expiry bug; both were remediated and preserved as historical runs. Final accepted freeze (`1d59c93`) fixes both.
- **External validity:** Scenarios are synthetic and deterministic over `MockSandbox` / in-process gateway; no live LLM agent loops or external network/email side effects were executed.
- **Construct validity:** Latency captures adapter normalization and AEGIS authorization overhead, excluding LLM inference and Docker container startup.
- **Statistical conclusion validity:** Small sample sizes (`n = 19` paired deterministic attempts, `n = 17`–`76` binary denominators) yield wide Wilson upper bounds (`4.8%`–`18.4%`) on zero-failure rates.
- **Environment limitations:** Live Docker container tests and unprivileged Windows symlink creation (`WinError 1314`) remain skipped on this host; POSIX `dir_fd` / `os.killpg` / `setrlimit` require Linux CI.
- **Not a production certification:** Results validate research-prototype invariants only.
