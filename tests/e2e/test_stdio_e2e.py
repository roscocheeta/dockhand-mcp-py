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

from dockhand_mcp.client import DockhandAPIError, DockhandAuthError, DockhandClient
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
                assert len(tool_names) == 299
                assert "prune_build_cache" in tool_names
                assert "get_environment_build_cache_prune_settings" in tool_names
                assert "export_vulnerabilities" in tool_names
                assert "review_git_stack" in tool_names
                assert "browse_dhi_catalog" in tool_names
                assert "list_backup_destinations" in tool_names
                assert "restore_backup" in tool_names
                assert "get_system_disk_usage" in tool_names
                assert "list_schedule_executions" in tool_names
                assert "check_self_update" in tool_names
                assert "list_roles" in tool_names
                assert "search_registry" in tool_names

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

                # 10. prune_build_cache JSON jobId response -> polled to completion
                pruned = await session.call_tool("prune_build_cache", {"all": True, "reserved_space": "1g"})
                assert pruned.isError is False
                pruned_data = json.loads(pruned.content[0].text)
                assert pruned_data["success"] is True
                assert pruned_data["reclaimed"] == 1024

                # 11. X-Dockhand-Env-Error: unreachable surfaces explicit error instead of empty list
                unreach = await session.call_tool("list_containers", {"environment_id": 99})
                assert unreach.isError is True
                assert "unreachable" in unreach.content[0].text.lower()

                # 12. review_git_stack redacts Compose flow-mapping secrets over real stdio
                rev = await session.call_tool("review_git_stack", {"stack_id": 1})
                assert rev.isError is False
                assert "leaked_old_flow" not in rev.content[0].text
                assert "leaked_new_flow" not in rev.content[0].text
                assert "APP_MODE: prod" in rev.content[0].text

                # 13. Backup destination secret redaction over real wire
                dest = await session.call_tool("get_backup_destination", {"destination_id": 1})
                assert dest.isError is False
                dest_text = dest.content[0].text
                for secret in ("leaked_repo_password", "BEGIN OPENSSH", "BEGIN CERTIFICATE", "leaked_s3_secret", "leaked_b2_key"):
                    assert secret not in dest_text
                assert "ap-southeast-2" in dest_text

                # 14. Backup snapshot file dump streams bounded prefix + redacts .env secrets
                dumped = await session.call_tool(
                    "dump_backup_snapshot_file",
                    {"snapshot_id": "snap1", "destination_id": 1, "path": "/stack/.env", "max_bytes": 1024},
                )
                assert dumped.isError is False
                dumped_data = json.loads(dumped.content[0].text)
                assert dumped_data["truncated"] is True
                assert dumped_data["bytesReturned"] == 1024
                assert "top_secret_backup_pw" not in dumped_data["content"]
                assert "***REDACTED***" in dumped_data["content"]

                # 15. Backup SSE run & restore over real chunked CRLF stream
                run_res = await session.call_tool("run_backup_config", {"config_id": 1})
                assert run_res.isError is False
                assert json.loads(run_res.content[0].text)["success"] is True

                rest_res = await session.call_tool(
                    "restore_backup",
                    {"destination_id": 1, "snapshot_id": "snap1", "confirm_overwrite": True},
                )
                assert rest_res.isError is False
                assert json.loads(rest_res.content[0].text)["success"] is True

                # 16. StrictInt rejects booleans over real MCP stdio before hitting server
                bad_strict = await session.call_tool(
                    "dump_backup_snapshot_file",
                    {"snapshot_id": "snap1", "destination_id": 1, "path": "/a", "max_bytes": True},
                )
                assert bad_strict.isError is True
                assert "max_bytes" in bad_strict.content[0].text

                # 17. Tier 1 E2E: volume file redaction + truncation, schedule execution log redaction,
                #     disk usage, self-update check, and batch container update SSE
                vf = await session.call_tool(
                    "get_volume_file_content",
                    {"name": "app-data", "path": "/.env", "max_bytes": 64},
                )
                assert vf.isError is False
                vf_data = json.loads(vf.content[0].text)
                assert vf_data["truncated"] is True
                assert "leaked_vol_secret" not in vf_data["content"]
                assert "***REDACTED***" in vf_data["content"]

                se = await session.call_tool(
                    "get_schedule_execution",
                    {"execution_id": 7, "max_log_bytes": 64},
                )
                assert se.isError is False
                se_data = json.loads(se.content[0].text)
                assert se_data["truncated"] is True
                assert "leaked_exec_tok" not in se_data["logs"]
                assert "***REDACTED***" in se_data["logs"]

                disk = await session.call_tool("get_system_disk_usage", {})
                assert disk.isError is False
                assert json.loads(disk.content[0].text)["imagesSize"] == 1024000

                su = await session.call_tool("check_self_update", {})
                assert su.isError is False
                assert json.loads(su.content[0].text)["updateAvailable"] is False

                bu = await session.call_tool("batch_update_containers", {"container_ids": ["c1", "c2"]})
                assert bu.isError is False
                assert json.loads(bu.content[0].text)["success"] is True

                # 18. Tier 2 E2E: MFA setup redacts secret, otpauthUrl, qrCode, recoveryCodes over real wire
                mfa = await session.call_tool("manage_user_mfa", {"user_id": 1, "action": "setup"})
                assert mfa.isError is False
                mfa_text = mfa.content[0].text
                for leak in ("JBSWY3DPEHPK3PXP_LEAK", "otpauth://", "base64,LEAK", "LEAK_DATAURL", "rec-1", "bk-1"):
                    assert leak not in mfa_text


@pytest.mark.asyncio
async def test_real_stdio_subprocess_export_vulnerabilities_to_file(tmp_path):
    """Verify export_vulnerabilities streams CSV directly to DOCKHAND_EXPORT_DIR with metadata-only MCP output."""
    with FakeDockhandServer() as fake:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dockhand_mcp.server"],
            env=_base_env(fake.base_url, {"DOCKHAND_EXPORT_DIR": str(tmp_path)}),
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(
                    "export_vulnerabilities",
                    {"environment_id": 1, "format": "csv", "save_to_file": True},
                )
                assert res.isError is False
                data = json.loads(res.content[0].text)
                assert data["saved"] is True
                assert data["filename"] == "vulns-e2e.csv"
                # Raw CSV content must NOT be echoed back into LLM context
                assert "CVE-2026-9999" not in res.content[0].text
                written = (tmp_path / "vulns-e2e.csv").read_text(encoding="utf-8")
                assert "CVE-2026-9999,critical,openssl" in written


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
                # Read-only backup tools ARE available; mutating/destructive backup tools are NOT
                assert "list_backup_destinations" in names
                assert "get_backup_destination" in names
                assert "dump_backup_snapshot_file" in names
                assert "create_backup_destination" not in names
                assert "delete_backup_destination" not in names
                assert "rotate_backup_destination_key" not in names
                assert "restore_backup" not in names
                assert "batch_delete_backup_snapshots" not in names
                assert "run_backup_config" not in names
                # Tier 1 read-only vs destructive isolation
                assert "browse_volume" in names
                assert "get_system_disk_usage" in names
                assert "check_self_update" in names
                assert "list_schedule_executions" in names
                assert "trigger_self_update" not in names
                assert "batch_update_containers" not in names
                assert "clear_scanner_cache" not in names
                assert "disconnect_container_from_network" not in names
                # Tier 2 read-only vs destructive isolation
                assert "list_roles" in names
                assert "search_registry" in names
                assert "get_hawser_status" in names
                assert "get_exposure_status" in names
                assert "manage_user_mfa" not in names
                assert "disable_user_mfa" not in names
                assert "delete_registry_image" not in names
                assert "delete_role" not in names
                assert "delete_hawser_token" not in names


def test_real_stdio_subprocess_missing_or_invalid_config_exits_nonzero():
    """Missing/invalid URL or credentials must exit non-zero, write error to stderr, and keep stdout empty."""
    base_env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}

    cases = [
        (base_env, "DOCKHAND_URL"),
        ({**base_env, "DOCKHAND_URL": "ftp://invalid.local", "DOCKHAND_API_TOKEN": "tok"}, "Invalid DOCKHAND_URL"),
        ({**base_env, "DOCKHAND_URL": "http://127.0.0.1:9999"}, "DOCKHAND_USERNAME"),
        ({**base_env, "DOCKHAND_URL": "http://127.0.0.1:9999", "DOCKHAND_API_TOKEN": "tok", "DOCKHAND_TIMEOUT": "-5"}, "DOCKHAND_TIMEOUT"),
    ]
    for env, expected_err in cases:
        proc = subprocess.run(
            [sys.executable, "-m", "dockhand_mcp.server"],
            input="",
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        assert proc.returncode != 0, f"Expected non-zero exit for {expected_err}, got {proc.returncode}"
        assert expected_err in proc.stderr, f"Expected {expected_err!r} on stderr, got {proc.stderr!r}"
        assert proc.stdout == ""


@pytest.mark.asyncio
async def test_real_stdio_subprocess_token_auth_read_only_and_base_url():
    """Spawn real server over stdio: verify Bearer token header, DOCKHAND_BASE_URL alias, and DOCKHAND_READ_ONLY."""
    with FakeDockhandServer() as fake:
        env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}
        env.update(
            {
                "DOCKHAND_BASE_URL": fake.base_url,
                "DOCKHAND_API_TOKEN": fake.valid_token,
                "DOCKHAND_READ_ONLY": "true",
                "DOCKHAND_TIMEOUT": "15.0",
            }
        )
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dockhand_mcp.server"],
            env=env,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                health = await session.call_tool("health_check", {})
                assert not health.isError
                assert json.loads(health.content[0].text)["status"] == "ok"

                # Verify Bearer header was actually sent over TCP and no cookie login occurred
                assert fake.login_count == 0
                health_reqs = [r for r in fake.recorded_requests if r["path"] == "/api/health"]
                assert len(health_reqs) == 1
                assert health_reqs[0]["method"] == "GET"
                assert health_reqs[0]["headers"].get("authorization") == f"Bearer {fake.valid_token}"

                # Mutating tool must be rejected and never reach the fake server
                start_res = await session.call_tool("start_container", {"container_id": "abc"})
                assert start_res.isError
                assert not any(r["method"] == "POST" for r in fake.recorded_requests)


@pytest.mark.asyncio
async def test_real_stdio_subprocess_verify_ssl_both_ways():
    """Spawn real server over stdio against self-signed TLS with DOCKHAND_VERIFY_SSL=false and true."""
    with FakeDockhandServer(use_tls=True) as fake_tls:
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKHAND_")}

        # DOCKHAND_VERIFY_SSL=false connects to self-signed HTTPS
        env_insecure = {
            **base_env,
            "DOCKHAND_URL": fake_tls.base_url,
            "DOCKHAND_API_TOKEN": fake_tls.valid_token,
            "DOCKHAND_VERIFY_SSL": "false",
        }
        async with stdio_client(
            StdioServerParameters(command=sys.executable, args=["-m", "dockhand_mcp.server"], env=env_insecure)
        ) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool("health_check", {})
                assert not res.isError
                assert json.loads(res.content[0].text)["status"] == "ok"
        assert any(r["path"] == "/api/health" for r in fake_tls.recorded_requests)

        # DOCKHAND_VERIFY_SSL=true rejects self-signed HTTPS
        fake_tls.recorded_requests.clear()
        env_strict = {
            **base_env,
            "DOCKHAND_URL": fake_tls.base_url,
            "DOCKHAND_API_TOKEN": fake_tls.valid_token,
            "DOCKHAND_VERIFY_SSL": "true",
        }
        async with stdio_client(
            StdioServerParameters(command=sys.executable, args=["-m", "dockhand_mcp.server"], env=env_strict)
        ) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool("health_check", {})
                assert res.isError
        assert fake_tls.recorded_requests == []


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

        # Verify follow_redirects=False raises DockhandAPIError on 302
        async with DockhandClient(fake.base_url, api_token=fake.valid_token) as token_client:
            with pytest.raises(DockhandAPIError) as exc_info:
                await token_client._request_raw("GET", "/api/redirect-test")
            assert exc_info.value.status_code == 302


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
            with pytest.raises(DockhandAPIError) as exc_info:
                await strict_client.health_check()
            assert exc_info.value.status_code == 503
            assert isinstance(exc_info.value.__cause__, httpx.ConnectError)
