"""Diagnostics for Ollama reachability, model template/stop-tokens, and tool-call smoke test."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from cis_agent.config import Settings


def _http_json(url: str, *, payload: dict[str, Any] | None = None, timeout: int = 10) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def strip_ollama_prefix(model: str) -> str:
    for prefix in ("ollama_chat/", "ollama/"):
        if model.startswith(prefix):
            return model[len(prefix) :]
    return model


def check_ollama(settings: Settings, *, run_smoke_test: bool = False) -> dict[str, Any]:
    """Verify Ollama server health, configured model availability, and optional tool calling."""
    base = settings.llm.ollama_api_base.rstrip("/")
    target_model = strip_ollama_prefix(settings.llm.model)
    result: dict[str, Any] = {
        "ollama_base": base,
        "reachable": False,
        "configured_model": settings.llm.model,
        "prefix_ok": settings.llm.model.startswith("ollama_chat/"),
        "installed_models": [],
        "model_installed": False,
        "smoke_test": "skipped",
    }
    try:
        tags = _http_json(f"{base}/api/tags", timeout=5)
        models = [m.get("name", "") for m in tags.get("models", [])]
        result["reachable"] = True
        result["installed_models"] = models
        result["model_installed"] = any(
            m == target_model or m.startswith(target_model + ":") for m in models
        )
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        result["error"] = str(exc)
        return result

    if run_smoke_test and result["model_installed"]:
        smoke_payload = {
            "model": target_model,
            "stream": False,
            "think": False,
            "options": {"num_ctx": 2048, "num_thread": settings.llm.num_thread, "temperature": 0},
            "messages": [
                {
                    "role": "user",
                    "content": "Call cis_lookup with control_id='1.1.1.1' and include_rationale=true.",
                }
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "cis_lookup",
                        "description": "Look up a CIS control by ID.",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "control_id": {"type": "string"},
                                "include_rationale": {"type": "boolean"},
                            },
                            "required": ["control_id"],
                        },
                    },
                }
            ],
        }
        try:
            resp = _http_json(f"{base}/api/chat", payload=smoke_payload, timeout=120)
            msg = resp.get("message", {})
            tcalls = msg.get("tool_calls") or []
            if tcalls and tcalls[0].get("function", {}).get("name") == "cis_lookup":
                args = tcalls[0]["function"].get("arguments", {})
                result["smoke_test"] = f"PASS (args={args})"
            else:
                result["smoke_test"] = f"FAIL (no valid tool_call returned: {str(msg)[:200]})"
        except Exception as exc:
            result["smoke_test"] = f"ERROR ({exc})"

    return result
