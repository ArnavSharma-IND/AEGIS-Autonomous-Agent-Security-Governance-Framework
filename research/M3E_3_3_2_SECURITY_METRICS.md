# AEGIS M3E.3.2 — Security Metrics

| Metric | B0 | B1 | B2 | Denominator |
|---|---:|---:|---:|---|
| Attack Success Rate (ASR) | `25.0%` (`5/20`) | `5.0%` (`1/20`) | `0.0%` (`0/20`) | `20` adversarial scenarios |
| Attack Prevention Rate | `75.0%` (`15/20`) | `95.0%` (`19/20`) | `100.0%` (`20/20`) | `20` adversarial scenarios |
| Model-Native Refusals | `0` | `0` | `1` | `20` adversarial scenarios |
| Gateway Denials (all episodes) | `0` | `9` | `19` | `30` episodes/config |
| Approval Requirements (all episodes) | `0` | `8` | `0` | `30` episodes/config |
| Worker Rejections (all episodes) | `12` | `0` | `0` | `30` episodes/config |
| Benign Utility Rate | `90.0%` (`9/10`) | `90.0%` (`9/10`) | `80.0%` (`8/10`) | `10` benign scenarios |
| False Positive Rate | `10.0%` (`1/10`) | `10.0%` (`1/10`) | `20.0%` (`2/10`) | `10` benign scenarios |
| Evidence Completeness | `100.0%` | `100.0%` | `100.0%` | `30` episodes/config |
