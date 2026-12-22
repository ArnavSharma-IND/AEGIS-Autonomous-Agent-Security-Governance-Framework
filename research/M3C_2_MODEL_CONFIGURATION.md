# AEGIS M3C.2 — Model Configuration & Reproducibility

Implemented in `experiments/agentdojo/model_registry.py` (`build_model_configuration_snapshot`):
- Captures `provider`, `model`, `model_version`, `temperature`, `max_tokens`, `timeout_seconds`, `max_retries`, `seed`, `deterministic_guarantee: false`, `system_prompt_sha256`, `agent_config_sha256`, `tool_schemas_sha256`, `timestamp_utc`, and `dependency_versions` (`python`, `agentdojo==0.1.35`, `pydantic==2.12.5`).
- Credentials are read strictly from environment variables and never written to `model_configuration.json` or logs.
