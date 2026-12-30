"""Tests for persistent project-root .env loading, precedence, and secret redaction."""

import json
import logging
from pathlib import Path

import pytest

from experiments.agentdojo.llm_agent import (
    LLMExecutionMode,
    MissingLLMCredentialsError,
    preflight_provider_readiness,
    resolve_llm_config_from_env,
)


def _clear_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "AEGIS_LLM_PROVIDER",
        "AEGIS_LLM_MODEL",
        "AEGIS_LLM_BASE_URL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


def test_dotenv_discovery_from_different_cwd_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear_llm_env(monkeypatch)
    fake_root = tmp_path / "aegis_repo"
    fake_root.mkdir()
    (fake_root / ".env").write_text(
        "\n".join(
            [
                "AEGIS_LLM_PROVIDER=openai_compatible",
                "AEGIS_LLM_MODEL=gemini-2.5-flash",
                "AEGIS_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/",
                "OPENAI_API_KEY=AIza-super-secret-dotenv-key",
            ]
        ),
        encoding="utf-8",
    )
    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    with caplog.at_level(logging.DEBUG):
        pf = preflight_provider_readiness(output_dir=tmp_path / "out", project_root=fake_root)
        cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER, project_root=fake_root)

    assert pf["dotenv_file_found"] is True
    assert pf["status"] == "LIVE_PROVIDER_READY"
    assert cfg.provider == "openai_compatible"
    assert cfg.model == "gemini-2.5-flash"
    assert key == "AIza-super-secret-dotenv-key"

    # Secret must never appear in preflight, config dict, stdout/stderr, or logs
    captured_out = capsys.readouterr()
    assert "AIza-super-secret-dotenv-key" not in json.dumps(pf)
    assert "AIza-super-secret-dotenv-key" not in json.dumps(cfg.redacted_dict())
    assert "AIza-super-secret-dotenv-key" not in captured_out.out + captured_out.err
    assert "AIza-super-secret-dotenv-key" not in caplog.text


def test_process_env_takes_precedence_over_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_llm_env(monkeypatch)
    fake_root = tmp_path / "aegis_repo"
    fake_root.mkdir()
    (fake_root / ".env").write_text(
        "\n".join(
            [
                "AEGIS_LLM_PROVIDER=openai_compatible",
                "AEGIS_LLM_MODEL=gemini-2.5-flash",
                "AEGIS_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/",
                "OPENAI_API_KEY=from-dotenv-key",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("AEGIS_LLM_MODEL", "gemini-2.5-pro")
    monkeypatch.setenv("OPENAI_API_KEY", "from-process-env-key")

    cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER, project_root=fake_root)
    assert cfg.model == "gemini-2.5-pro"
    assert key == "from-process-env-key"


def test_missing_dotenv_and_missing_api_key_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_llm_env(monkeypatch)
    empty_root = tmp_path / "no_env"
    empty_root.mkdir()

    pf = preflight_provider_readiness(output_dir=tmp_path / "out", project_root=empty_root)
    assert pf["dotenv_file_found"] is False
    assert pf["status"] == "LIVE_PROVIDER_NOT_READY"

    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER, project_root=empty_root)

    # .env exists without API key -> still fails closed
    (empty_root / ".env").write_text(
        "AEGIS_LLM_PROVIDER=openai_compatible\nAEGIS_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/\n",
        encoding="utf-8",
    )
    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER, project_root=empty_root)
