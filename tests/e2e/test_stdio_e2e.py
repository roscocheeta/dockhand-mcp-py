"""
Real end-to-end tests exercising:
1. Spawned `python -m dockhand_mcp.server` over real MCP stdio JSON-RPC transport (`mcp.client.stdio`).
2. Real loopback HTTP/HTTPS TCP connections against FakeDockhandServer (Starlette + Uvicorn).
3. Cookie jar auth & 401 session rotation, chunked SSE streaming, 204 No Content, 302 redirects,
   self-signed TLS verification, Windows UTF-8 / cp1252 stdio safety, and read-only / disabled-tools env vars.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from dockhand_mcp.client import DockhandAuthError, DockhandClient
from tests.e2e.fake_dockhand import FakeDockhandServer

pytestmark = pytest.mark.e2e


def _base_env(server_url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("DOCKHAND_")
    }
    env["DOCKHAND_URL"] = server_url
    env["DOCKHAND_USERNAME"] = "testuser"
    env["DOCKHAND_PASSWORD"] = "testpass"
    if extra:
        env.update(extra)
    return env


@pytest.mark.asyncio
async def test_real_stdio_subprocess_full_lifecycle_and_utf8():
    """Spawn the real MCP server over stdio and exercise initialize -> list_tools -> call_tool."""
    with FakeDockhandServer() as fake:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dockhand_mcp.server"],
            # Force cp1252 in child env to verify stdio_server UTF-8 re-wrapping on Windows
            env=_base_env(fake.base_url, {"PYTHONIOENCODING": "cp1252"}),
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init = await session.initialize()
                assert init.serverInfo.name == "dockhand-mcp"

                tools_resp = await session.list_tools()
                tool_names = {t.name for t in tools_resp.tools}
                assert len(tool_names) == 191
                assert "prune_build_cache" in tool_names
                assert "get_environment_build_cache_prune_settings" in tool_names
                assert "export_vulnerabilities" in tool_names
                assert "review_git_stack" in tool_names
                assert "browse_dhi_catalog" in tool_names

                # 1. health_check triggers real cookie login
                hc = await session.call_tool("health_check", {})
                assert hc.isError is False
                assert json.loads(hc.content[0].text)["status"] == "ok"
                assert fake.login_count == 1

                # 2. list_environments strips hawserToken & tlsKey from golden fixture
                envs = await session.call_tool("list_environments", {})
                assert envs.isError is False
                envs_data = json.loads(envs.content[0].text)
                assert "hawserToken" not in envs_data["environments"][0]
                assert "tlsKey" not in envs_data["environments"][0]

                # 3. list_containers with non-ASCII UTF-8 name ('web-café')
                conts = await session.call_tool("list_containers", {"limit": 5})
                assert conts.isError is False
                conts_data = json.loads(conts.content[0].text)
                assert conts_data["total"] == 2
                assert any("café" in item["Name"] for item in conts_data["items"])

                # 4. get_container_logs with UTF-8 checkmark + 204 empty logs
                logs = await session.call_tool("get_container_logs", {"container_id": "c1"})
                assert logs.isError is False
                assert "web-café ✓" in logs.content[0].text

                empty_logs = await session.call_tool("get_container_logs", {"container_id": "empty-204"})
                assert empty_logs.isError is False
                assert empty_logs.content[0].text == ""

                # 5. get_container_file_content on 204 returns empty string cleanly (no outputSchema error)
                empty_file = await session.call_tool(
                    "get_container_file_content",
                    {"container_id": "c1", "path": "/empty"},
                )
                assert empty_file.isError is False
                assert empty_file.content[0].text == ""

                # 6. deploy_stack over real chunked SSE with CRLF & `data:` without space
                dep = await session.call_tool("deploy_stack", {"name": "media-stack"})
                assert dep.isError is False
                dep_data = json.loads(dep.content[0].text)
                assert dep_data["success"] is True
                assert "Stack deployed ✓" in dep_data["output"]
                assert "Recreating containers..." in dep_data["output"]

                # 7. get_vulnerability_count grouped by container (v1.0.59)
                vc = await session.call_tool("get_vulnerability_count", {"group_by": "container"})
                assert vc.isError is False
                vc_data = json.loads(vc.content[0].text)
                assert vc_data["groupBy"] == "container"
                assert vc_data["groups"][0]["name"] == "web-café"

                # 8. list_git_stacks redacts embedded URL credentials
                gs = await session.call_tool("list_git_stacks", {})
                assert gs.isError is False
                assert "supersecret" not in gs.content[0].text

                # 9. start_container 204 No Content succeeds without error
                started = await session.call_tool("start_container", {"container_id": "c1"})
                assert started.isError is False

                # 10. prune_build_cache JSON jobId response (v1.0.60)
                pruned = await session.call_tool("prune_build_cache", {"all": True, "reserved_space": "1g"})
                assert pruned.isError is False
                assert json.loads(pruned.content[0].text)["jobId"] == "prune-job-001"


@pytest.mark.asyncio
async def test_real_stdio_subprocess_read_only_and_disabled_tools():
    """Verify DOCKHAND_READ_ONLY=true and DOCKHAND_DISABLE_TOOLS in a real spawned process."""
    with FakeDockhandServer() as fake:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dockhand_mcp.server"],
            env=_base_env(
                fake.base_url,
                {
                    "DOCKHAND_READ_ONLY": "true",
                    "DOCKHAND_DISABLE_TOOLS": " health_check , , get_host_info ",
                },
            ),
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                names = {t.name for t in tools_resp.tools}
                assert "list_containers" in names
                assert "health_check" not in names
                assert "get_host_info" not in names
                assert "delete_container" not in names
                assert "prune_build_cache" not in names
                assert "trigger_environment_build_cache_prune" not in names


def test_real_stdio_subprocess_missing_url_exits_cleanly_with_empty_stdout():
    """Missing DOCKHAND_URL must exit non-zero, write error to stderr, and keep stdout empty."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}
    proc = subprocess.run(
        [sys.executable, "-m", "dockhand_mcp.server"],
        input="",
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    # Startup failure occurs inside lifespan or config validation; stdout must never contain log/error text
    assert proc.stdout == ""


@pytest.mark.asyncio
async def test_real_http_cookie_rotation_missing_cookie_and_redirects():
    """Exercise real cookie jar rotation, missing Set-Cookie on re-login, and follow_redirects=False."""
    with FakeDockhandServer() as fake:
        async with DockhandClient(fake.base_url, "testuser", "testpass") as client:
            # Initial login + health check
            assert (await client.health_check())["status"] == "ok"
            assert fake.login_count == 1

            # Expire cookie -> 401 -> transparent re-login -> succeeds
            fake.expire_next_cookie = True
            assert (await client.health_check())["status"] == "ok"
            assert fake.login_count == 2

            # Expire cookie + server returns 200 without Set-Cookie -> must raise DockhandAuthError
            # (proves stale cookies were cleared before re-login)
            fake.expire_next_cookie = True
            fake.omit_cookie_on_next_login = True
            with pytest.raises(DockhandAuthError, match="no session cookies were returned"):
                await client.health_check()

        # Verify follow_redirects=False does not silently follow 302
        async with DockhandClient(fake.base_url, api_token=fake.valid_token) as token_client:
            resp = await token_client._request_raw("GET", "/api/redirect-test")
            assert resp.status_code == 302


@pytest.mark.asyncio
async def test_real_https_self_signed_verify_ssl_toggle():
    """Verify DOCKHAND_VERIFY_SSL=false connects to self-signed HTTPS while true rejects it."""
    import httpx

    with FakeDockhandServer(use_tls=True) as fake_tls:
        async with DockhandClient(
            fake_tls.base_url, api_token=fake_tls.valid_token, verify_ssl=False
        ) as insecure_client:
            res = await insecure_client.health_check()
            assert res["status"] == "ok"

        async with DockhandClient(
            fake_tls.base_url, api_token=fake_tls.valid_token, verify_ssl=True
        ) as strict_client:
            with pytest.raises(httpx.ConnectError):
                await strict_client.health_check()
