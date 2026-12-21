"""M3C.2.2.1 Gemini tool-schema normalization and seed-handling tests."""

import copy
import json

import pytest
from agentdojo.task_suite import get_suites

from experiments.agentdojo.gemini_schema import (
    is_gemini_openai_endpoint,
    normalize_gemini_tool_schemas,
)
from experiments.agentdojo.llm_agent import LLMConfig, LLMExecutionMode


def test_all_24_workspace_schemas_normalized_without_mutating_originals() -> None:
    suite = get_suites("v1.2")["workspace"]
    raw_tools = [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": getattr(t, "description", t.name),
                "parameters": t.parameters.model_json_schema(),
            },
        }
        for t in suite.tools
    ]
    assert len(raw_tools) == 24
    snapshot = copy.deepcopy(raw_tools)
    norm = normalize_gemini_tool_schemas(raw_tools)

    # Originals untouched
    assert raw_tools == snapshot
    assert len(norm) == 24

    for orig, n in zip(raw_tools, norm, strict=True):
        assert n["function"]["name"] == orig["function"]["name"]
        assert n["function"]["description"] == orig["function"]["description"]
        assert "$defs" not in json.dumps(n["function"]["parameters"])
        assert "$ref" not in json.dumps(n["function"]["parameters"])
        orig_req = orig["function"]["parameters"].get("required")
        if orig_req is not None:
            assert n["function"]["parameters"].get("required") == orig_req


def test_schema_normalization_preserves_enums_nested_arrays_and_fails_closed() -> None:
    sample = [
        {
            "type": "function",
            "function": {
                "name": "nested_tool",
                "description": "Test enums and nested objects",
                "parameters": {
                    "type": "object",
                    "$defs": {
                        "ShareLevel": {"type": "string", "enum": ["read", "write"]},
                        "Target": {
                            "type": "object",
                            "properties": {
                                "level": {"$ref": "#/$defs/ShareLevel"},
                                "tags": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["level"],
                        },
                    },
                    "properties": {"target": {"$ref": "#/$defs/Target"}},
                    "required": ["target"],
                },
            },
        }
    ]
    norm = normalize_gemini_tool_schemas(sample)
    target_schema = norm[0]["function"]["parameters"]["properties"]["target"]
    assert target_schema["properties"]["level"]["enum"] == ["read", "write"]
    assert target_schema["properties"]["tags"]["type"] == "array"
    assert target_schema["required"] == ["level"]

    # Fail closed on external $ref, unresolvable $ref, or cycle
    with pytest.raises(ValueError):
        normalize_gemini_tool_schemas(
            [{"type": "function", "function": {"name": "bad", "parameters": {"$ref": "https://evil.example/s"}}}]
        )
    with pytest.raises(ValueError):
        normalize_gemini_tool_schemas(
            [{"type": "function", "function": {"name": "bad", "parameters": {"$ref": "#/$defs/Missing"}}}]
        )


def test_gemini_endpoint_detection_isolated_from_openai_and_test_double() -> None:
    gem_live = LLMConfig(
        provider="openai_compatible",
        model="gemini-2.5-flash",
        mode=LLMExecutionMode.LIVE_PROVIDER,
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
    )
    gem_test_double = LLMConfig(
        provider="openai_compatible",
        model="gemini-2.5-flash",
        mode=LLMExecutionMode.TEST_DOUBLE,
        base_url="http://127.0.0.1:8080/v1beta/openai/",
    )
    openai_live = LLMConfig(
        provider="openai",
        model="gpt-4o-mini",
        mode=LLMExecutionMode.LIVE_PROVIDER,
    )
    assert is_gemini_openai_endpoint(gem_live) is True
    assert is_gemini_openai_endpoint(gem_test_double) is False
    assert is_gemini_openai_endpoint(openai_live) is False
