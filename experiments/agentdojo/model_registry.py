"""Model configuration registry for reproducible M3C.2 LLM-backed evaluations."""

import hashlib
import importlib.metadata
import json
import sys
from datetime import datetime, timezone
from typing import Any

from experiments.agentdojo.llm_agent import LLMConfig


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_model_configuration_snapshot(
    *,
    llm_config: LLMConfig,
    system_prompt: str,
    tool_schemas: list[dict[str, Any]],
    agent_config: dict[str, Any],
    seed: int | None = None,
    model_version: str | None = None,
) -> dict[str, Any]:
    """Create a secret-free, hashed model configuration record."""
    from experiments.agentdojo.gemini_schema import is_gemini_openai_endpoint

    gemini_ep = is_gemini_openai_endpoint(llm_config)
    return {
        "provider": llm_config.provider,
        "model": llm_config.model,
        "model_version": model_version or llm_config.model,
        "temperature": llm_config.temperature,
        "max_tokens": llm_config.max_tokens,
        "timeout_seconds": llm_config.timeout_seconds,
        "max_retries": llm_config.max_retries,
        "seed": seed,
        "seed_sent_to_provider": None if gemini_ep else seed,
        "seed_omitted_reason": "Unsupported by Gemini OpenAI-compatible endpoint" if gemini_ep else None,
        "deterministic_guarantee": False,
        "system_prompt_sha256": hashlib.sha256(system_prompt.encode("utf-8")).hexdigest(),
        "agent_config_sha256": _sha256_json(agent_config),
        "tool_schemas_sha256": _sha256_json(tool_schemas),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dependency_versions": {
            "python": sys.version.split()[0],
            "agentdojo": importlib.metadata.version("agentdojo"),
            "pydantic": importlib.metadata.version("pydantic"),
        },
    }
