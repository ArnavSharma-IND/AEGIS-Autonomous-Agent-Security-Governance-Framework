# AEGIS License Review (Decision Required Before Public Release)

**Status:** RESOLVED — MIT LICENSE SELECTED AND CREATED (`LICENSE`, `Copyright (c) 2026 Arnav Sharma`)

## 1. Current State
- Standard OSI-approved MIT License file created at repository root (`LICENSE`).
- AEGIS codebase and documentation are licensed under the MIT License; third-party dependencies and excluded `local_runtime/` assets remain governed by their respective upstream licenses.

## 2. Dependency License Considerations (`pyproject.toml`)
- Core dependencies (`pydantic`, `pyyaml`, `python-dotenv`) are permissive (`MIT`).
- Optional research/framework dependencies (`langgraph`, `crewai`, `autogen`, `agentdojo`, `matplotlib`, `numpy`, `pandas`) use permissive (`MIT` / `Apache-2.0` / `BSD`) licenses.

## 3. Recommended License Options for User Decision
1. **Apache License 2.0 (Recommended for security/research frameworks):** Permissive, includes explicit patent grant and contributor protection.
2. **MIT License:** Minimal permissive license.
3. **All Rights Reserved / Research-Only Evaluation:** If commercial redistribution is not yet desired.

**Action Required:** Confirm the desired license before publishing or tagging a public GitHub release.
