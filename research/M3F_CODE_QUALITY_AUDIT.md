# AEGIS M3F — Source-Code Quality Audit

**Tools Run:** `python -m ruff check aegis experiments tests`, `python -m mypy aegis` (`90` files checked)

## Findings by Severity

| Severity | Count / Scope | Finding | Proposed Change | Approval Needed? |
|---|---|---|---|---|
| **Critical** | `0` | None | — | — |
| **High** | `0` | None | — | — |
| **Medium** | `2` (`mypy`) | `aegis/engines/enforcement/controller.py` L85/92/99 Literal narrowing on `EnforcementDecisionType`; `aegis/adapters/agentdojo/adapter.py` L71 `raw_args` `Any \| None` | Annotate variable as `EnforcementDecisionType` and guard `raw_args or {}` | Yes (core/adapter code; deferred to keep historical code untouched) |
| **Low** | `2` (`mypy` stubs) | Missing type stubs for `yaml` (`aegis/engines/policy/parser.py`) and `agentdojo` (`aegis/adapters/agentdojo/adapter.py`) | Add `# type: ignore[import-untyped]` or `types-PyYAML` | No (deferred) |
| **Informational** | `2,125` (`ruff`) | Formatting/style items across `aegis/`, `experiments/`, `tests/` (predominantly `E501` line length > 100, `I001` import sort, `B009` `getattr`) | Run `ruff check --fix` + `ruff format` in a dedicated formatting PR after M3F | Yes (broad diff) |

No broad refactoring was performed so that all M3E.3.3–M3E.7 historical experiments remain byte-for-byte reproducible.
