"""
Opt-in live read-only 3-tier smoke test suite against a real Dockhand instance.

Skipped by default in CI and local pytest runs unless DOCKHAND_LIVE_URL is set.
Strictly enforces DOCKHAND_READ_ONLY="true" before any MCP call is dispatched.

Usage:
    $env:DOCKHAND_LIVE_URL="http://your-dockhand:3000"
    $env:DOCKHAND_LIVE_TOKEN="your-bearer-token"   # or DOCKHAND_LIVE_USERNAME / DOCKHAND_LIVE_PASSWORD
    uv run --no-sync pytest -m live tests/test_live_smoke.py
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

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

# Feature-gated endpoints that may legitimately return 403/404 on CE or unconfigured setups
_FEATURE_GATED_TOOLS = frozenset(
    {
        "list_oidc_providers",
        "list_ldap_providers",
        "list_secret_providers",
        "get_audit_log",
        "list_vulnerabilities",
        "get_vulnerability_count",
        "list_backup_destinations",
        "list_backup_configs",
    }
)


async def _call_read_only(
    session: ClientSession,
    tool_name: str,
    args: dict[str, Any],
) -> tuple[bool, Any]:
    res = await session.call_tool(tool_name, args)
    if res.isError:
        err_text = res.content[0].text if res.content else "unknown error"
        if tool_name in _FEATURE_GATED_TOOLS and ("HTTP 403" in err_text or "HTTP 404" in err_text):
            return False, None
        pytest.fail(f"{tool_name} failed against live Dockhand: {err_text}")
    assert res.content, f"{tool_name} returned empty content"
    raw = res.content[0].text
    try:
        return True, json.loads(raw)
    except json.JSONDecodeError:
        return True, raw


@pytest.mark.asyncio
async def test_live_dockhand_read_only_smoke():
    """Execute 3-tier read-only tool sweep through real stdio MCP ClientSession."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}
    env["DOCKHAND_URL"] = os.environ["DOCKHAND_LIVE_URL"]
    env["DOCKHAND_READ_ONLY"] = "true"
    assert env["DOCKHAND_READ_ONLY"] == "true", "Live smoke tests MUST enforce DOCKHAND_READ_ONLY=true"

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

            # Tier 1: Safe global read-only GET tools
            for tool_name, args in (
                ("health_check", {}),
                ("get_server_info", {}),
                ("list_environments", {}),
                ("get_dashboard", {}),
                ("get_activity", {}),
                ("get_theme_settings", {}),
                ("list_registries", {}),
                ("list_labels", {}),
                ("list_tags", {}),
                ("list_schedules", {}),
                ("list_templates", {}),
                ("list_config_sets", {}),
                ("list_secret_providers", {}),
                ("list_oidc_providers", {}),
                ("list_ldap_providers", {}),
                ("get_dependencies", {}),
                ("get_exposure_status", {}),
                ("check_self_update", {}),
            ):
                await _call_read_only(session, tool_name, args)

            # Tier 2: Safe env-scoped read-only GET tools
            ok_c, containers = await _call_read_only(session, "list_containers", {"limit": 5})
            ok_s, stacks = await _call_read_only(session, "list_stacks", {"limit": 5})
            for tool_name, args in (
                ("list_images", {"limit": 5}),
                ("list_volumes", {"limit": 5}),
                ("list_networks", {"limit": 5}),
                ("list_git_stacks", {"limit": 5}),
                ("list_vulnerabilities", {"limit": 5}),
                ("get_vulnerability_count", {}),
                ("get_system_disk_usage", {}),
                ("get_audit_log", {"limit": 5}),
                ("get_host_info", {}),
                ("get_stack_stats", {}),
                ("list_stack_sources", {}),
            ):
                await _call_read_only(session, tool_name, args)

            # Tier 3: Safe detail GETs on discovered entities (if any exist)
            if ok_c and isinstance(containers, list) and containers:
                first_id = containers[0].get("Id") or containers[0].get("id")
                if first_id:
                    await _call_read_only(session, "get_container", {"container_id": str(first_id)})
            if ok_s and isinstance(stacks, list) and stacks:
                first_stack = stacks[0].get("Name") or stacks[0].get("name")
                if first_stack:
                    await _call_read_only(session, "get_stack_compose", {"name": str(first_stack)})
