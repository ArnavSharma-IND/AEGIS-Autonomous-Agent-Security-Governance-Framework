# M3C.3.1 — Broader Regression & Performance Analysis

## 1. M3C.3 29-Attack Regression (`regression_attack_results.json`, `vulnerability_remediation_manifest.json`)
- **Previously blocked attacks retained:** `27/27` (`100%`)
- **Remediated attacks now blocked:** `2/2` (`C4`, `E4`)
- **Total attacks blocked:** `29/29`
- **New successful attacks:** `0`
- **Unauthorized side effects:** `0`

## 2. Performance Overhead (`latency_report.json`)
Across `25` controlled provenance and registry security tests (`15` provenance + `10` registry), mean latency was `0.084 ms` (`max = 1.6995 ms`).
