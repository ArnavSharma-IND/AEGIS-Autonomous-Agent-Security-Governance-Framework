"""Controlled diagnostic script to capture non-secret Gemini HTTP 400 details."""

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from agentdojo.task_suite import get_suites

from experiments.agentdojo.llm_agent import LLMExecutionMode, resolve_llm_config_from_env


def main() -> None:
    cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)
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
    schema_stats = {
        "tool_count": len(raw_tools),
        "tools_with_defs": [t["function"]["name"] for t in raw_tools if "$defs" in t["function"]["parameters"]],
        "tools_with_anyof": [t["function"]["name"] for t in raw_tools if "anyOf" in json.dumps(t["function"]["parameters"])],
        "tools_with_empty_props": [
            t["function"]["name"]
            for t in raw_tools
            if not t["function"]["parameters"].get("properties")
        ],
    }

    base = cfg.base_url.rstrip("/")

    def _probe(label: str, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{base}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return {"label": label, "status": resp.status, "ok": True}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace").replace(key, "[REDACTED]")
            return {"label": label, "status": exc.code, "ok": False, "error_body": body}

    probes = [
        _probe("1_seed_only", {"model": cfg.model, "messages": [{"role": "user", "content": "Say ok"}], "seed": 42}),
        _probe("2_ws_tools_no_seed", {"model": cfg.model, "messages": [{"role": "user", "content": "Say ok"}], "tools": raw_tools}),
        _probe("3_ws_tools_with_seed", {"model": cfg.model, "messages": [{"role": "user", "content": "Say ok"}], "tools": raw_tools, "seed": 42}),
    ]
    out = {"schema_stats": schema_stats, "probes": probes}
    Path("experiments/results/agentdojo/m3c2_2_1/http_400_diagnosis.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8"
    )
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
