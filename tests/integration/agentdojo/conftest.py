"""Isolate LLM environment variables across AgentDojo integration tests."""

import os
from collections.abc import Iterator

import pytest

_LLM_ENV_KEYS = (
    "AEGIS_LLM_PROVIDER",
    "AEGIS_LLM_MODEL",
    "AEGIS_LLM_BASE_URL",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
)


@pytest.fixture(autouse=True)
def _restore_llm_env() -> Iterator[None]:
    snapshot = {k: os.environ.get(k) for k in _LLM_ENV_KEYS}
    try:
        yield
    finally:
        for k, val in snapshot.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val
