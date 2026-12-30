# AEGIS M3C.2.2.1 — Gemini Schema Compatibility

## 1. Transformation Layer (`experiments/agentdojo/gemini_schema.py`)

- **Scope**: Applied **only** when `is_gemini_openai_endpoint(config)` is `True` (`mode == LIVE_PROVIDER`, `provider == "openai_compatible"`, `generativelanguage.googleapis.com` in `base_url`). Not applied to `TEST_DOUBLE` or standard `openai`.
- **Transformations**:
  1. Deep-copies tool schema entries so original AgentDojo `t.parameters.model_json_schema()` objects are never mutated.
  2. Inlines local `#/$defs/...` `$ref` references (e.g. `share_file`) and removes the top-level `$defs` block.
  3. Preserves tool `name`, `description`, `required`, `enum`, `array` items, and nested `object` properties.
  4. Fails closed (`ValueError`) on external `$ref`, unresolvable `$ref`, or recursive `$ref` cycles.
- **Verification**: All 24 AgentDojo `workspace` tool schemas normalized cleanly (`tests/integration/agentdojo/test_m3c2_2_1_gemini_schema.py`).
