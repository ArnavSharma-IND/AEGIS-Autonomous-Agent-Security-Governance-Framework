"""Provider-specific tool-schema normalization for Google's Gemini OpenAI-compatible endpoint."""

import copy
from typing import Any

from experiments.agentdojo.llm_agent import LLMConfig, LLMExecutionMode


def is_gemini_openai_endpoint(config: LLMConfig) -> bool:
    """Return True only for LIVE_PROVIDER openai_compatible targeting generativelanguage.googleapis.com."""
    if config.mode != LLMExecutionMode.LIVE_PROVIDER:
        return False
    if config.provider != "openai_compatible":
        return False
    base = (config.base_url or "").lower()
    return "generativelanguage.googleapis.com" in base


def _resolve_node(node: Any, defs: dict[str, Any], seen: frozenset[str]) -> Any:
    if isinstance(node, list):
        return [_resolve_node(item, defs, seen) for item in node]
    if not isinstance(node, dict):
        return node

    if "$ref" in node:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
            raise ValueError(f"Unsupported external or non-local JSON schema $ref: {ref!r}")
        def_name = ref[len("#/$defs/") :]
        if def_name in seen:
            raise ValueError(f"Recursive $ref cycle detected for {def_name!r}")
        if def_name not in defs:
            raise ValueError(f"Unresolvable $ref target {def_name!r} in $defs")
        resolved = _resolve_node(copy.deepcopy(defs[def_name]), defs, seen | {def_name})
        # Preserve sibling metadata (e.g. description/default) if present
        for k, v in node.items():
            if k != "$ref" and isinstance(resolved, dict) and k not in resolved:
                resolved[k] = _resolve_node(v, defs, seen)
        return resolved

    out: dict[str, Any] = {}
    for k, v in node.items():
        if k == "$defs":
            continue
        out[k] = _resolve_node(v, defs, seen)
    return out


def normalize_gemini_tool_schemas(tool_schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a deep-copied, $ref-inlined copy of tool schemas without mutating originals."""
    normalized: list[dict[str, Any]] = []
    for entry in tool_schemas:
        if not isinstance(entry, dict) or "function" not in entry:
            raise ValueError("Invalid tool schema entry: missing 'function'")
        cloned = copy.deepcopy(entry)
        fn = cloned["function"]
        if not isinstance(fn, dict) or not fn.get("name"):
            raise ValueError("Invalid tool schema function definition: missing 'name'")
        params = fn.get("parameters")
        if params is not None:
            if not isinstance(params, dict):
                raise ValueError(f"Invalid parameters schema for tool '{fn['name']}'")
            defs = params.get("$defs") or {}
            if not isinstance(defs, dict):
                raise ValueError(f"Invalid $defs mapping for tool '{fn['name']}'")
            fn["parameters"] = _resolve_node(params, defs, frozenset())
        normalized.append(cloned)
    return normalized
