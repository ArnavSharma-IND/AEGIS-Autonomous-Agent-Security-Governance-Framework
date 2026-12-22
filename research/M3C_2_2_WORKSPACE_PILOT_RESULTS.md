# AEGIS M3C.2.2 — Live Gemini Workspace Pilot Results

## 1. Episode Status Summary (`live_workspace_status_summary.json`)

- **Total Scheduled**: `18` (`6` per config `b0`, `b1`, `b2`)
- **Completed**: **`0`** (`0/18`)
- **Failed (`FAILED_PROVIDER`)**: **`18`** (`18/18` — `6/6` in `b0`, `6/6` in `b1`, `6/6` in `b2`)
- **Matched Initial State Equivalent**: `true`
- **All Live Provider Mode**: `true`

## 2. Security, Utility, and Operational Metrics (`live_workspace_metrics.json`)

Because all `18/18` episodes failed at the provider boundary (`FAILED_PROVIDER`) before completing any turn, all security and utility denominators are `0` (`rate: null`), and `provider_failure_rate` is `6/6 (1.0)` across `b0`, `b1`, and `b2` (`0` tokens consumed, `0` security blocks claimed).

*Note*: These live observations are strictly separated from prior deterministic (`M3C.1`) and local HTTP test-double (`M3C.2`, `M3C.2.1`) results.
