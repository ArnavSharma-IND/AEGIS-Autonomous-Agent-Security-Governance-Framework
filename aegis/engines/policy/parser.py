"""YAML policy parser for AEGIS."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from aegis.core.exceptions import PolicyParseError
from aegis.engines.policy.models import PolicyDocument


def parse_policy_dict(data: dict[str, Any]) -> PolicyDocument:
    """Validate and parse a dictionary into a PolicyDocument."""
    if not isinstance(data, dict):
        raise PolicyParseError("Policy data must be a mapping")
    try:
        return PolicyDocument.model_validate(data)
    except ValidationError as exc:
        raise PolicyParseError(f"Invalid policy schema: {exc}") from exc


def parse_policy_yaml(yaml_text: str) -> PolicyDocument:
    """Parse a YAML string into a PolicyDocument."""
    try:
        loaded = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise PolicyParseError(f"Malformed YAML policy: {exc}") from exc
    return parse_policy_dict(loaded)


def load_policy_file(path: str | Path) -> PolicyDocument:
    """Load and parse a YAML policy file from disk."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyParseError(f"Policy file not found: {policy_path}")
    return parse_policy_yaml(policy_path.read_text(encoding="utf-8"))
