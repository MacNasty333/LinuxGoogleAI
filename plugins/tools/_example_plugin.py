"""Example tool plugin template (leading underscore prevents auto-loading).

Copy this file without the leading underscore, implement your tool function(s)
with type hints and docstrings, and run `/tools reload` inside cis-agent.
"""

from __future__ import annotations

from typing import Any


def example_ping(label: str = "ok") -> dict[str, Any]:
    """Return a simple diagnostic ping response.

    Args:
        label: Label to echo back.
    """
    return {"status": "ok", "label": label}


TOOLS = [example_ping]
