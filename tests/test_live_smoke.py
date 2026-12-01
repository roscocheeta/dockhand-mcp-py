"""
Opt-in live read-only smoke test against a real Dockhand instance.

Skipped by default in CI and local pytest runs unless DOCKHAND_LIVE_URL is set.
Usage:
    $env:DOCKHAND_LIVE_URL="http://your-dockhand:3000"
    $env:DOCKHAND_LIVE_TOKEN="your-bearer-token"   # or DOCKHAND_LIVE_USERNAME / DOCKHAND_LIVE_PASSWORD
    uv run --no-sync pytest -m live tests/test_live_smoke.py
"""

from __future__ import annotations

import json
import os
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not os.environ.get("DOCKHAND_LIVE_URL"),
        reason="Set DOCKHAND_LIVE_URL to run opt-in live Dockhand smoke tests.",
    ),
]


@pytest.mark.asyncio
async def test_live_dockhand_read_only_smoke():
    """Execute read-only tools through a real stdio MCP ClientSession against a live Dockhand host."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}
    env["DOCKHAND_URL"] = os.environ["DOCKHAND_LIVE_URL"]
    env["DOCKHAND_READ_ONLY"] = "true"
    if os.environ.get("DOCKHAND_LIVE_TOKEN"):
        env["DOCKHAND_API_TOKEN"] = os.environ["DOCKHAND_LIVE_TOKEN"]
    else:
        env["DOCKHAND_USERNAME"] = os.environ.get("DOCKHAND_LIVE_USERNAME", "")
        env["DOCKHAND_PASSWORD"] = os.environ.get("DOCKHAND_LIVE_PASSWORD", "")
    if os.environ.get("DOCKHAND_LIVE_VERIFY_SSL"):
        env["DOCKHAND_VERIFY_SSL"] = os.environ["DOCKHAND_LIVE_VERIFY_SSL"]

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "dockhand_mcp.server"],
        env=env,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            for tool_name, args in (
                ("health_check", {}),
                ("get_server_info", {}),
                ("list_environments", {}),
                ("list_containers", {"limit": 5}),
                ("list_stacks", {"limit": 5}),
                ("list_git_stacks", {"limit": 5}),
                ("list_vulnerabilities", {"limit": 5}),
                ("get_vulnerability_count", {}),
            ):
                res = await session.call_tool(tool_name, args)
                assert res.isError is False, f"{tool_name} failed: {res.content}"
                assert res.content, f"{tool_name} returned empty content"
                # Ensure valid JSON payload
                json.loads(res.content[0].text)
