import pytest
import respx
from httpx import Response
from dockhand_mcp.client import DockhandClient
from mcp.server.fastmcp import Context

# We need a mock Context object since FastMCP handles the real one
class MockRequestContext:
    def __init__(self, client):
        self.lifespan_context = {"dockhand": client}

class MockContext:
    def __init__(self, client):
        self.request_context = MockRequestContext(client)

@pytest.fixture
def mock_ctx(mock_client):
    return MockContext(mock_client)

@pytest.mark.asyncio
async def test_list_environments(mock_client, mock_ctx):
    # The tools are imported inside the test so they don't break if run outside FastMCP context
    from dockhand_mcp.tools.environments import list_environments
    
    mock_data = [
        {"Id": 1, "Name": "local", "URL": "unix:///var/run/docker.sock", "hawserToken": "secret"},
        {"Id": 2, "Name": "remote", "URL": "tcp://1.2.3.4:2375"}
    ]
    
    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(return_value=Response(200, json=mock_data))
        
        # Test the tool
        result = await list_environments(ctx=mock_ctx)
        
        # Ensure hawserToken is stripped out for security
        assert "environments" in result
        envs = result["environments"]
        assert len(envs) == 2
        assert envs[0]["Id"] == 1
        assert "hawserToken" not in envs[0]
        assert "tlsKey" not in envs[0]

@pytest.mark.asyncio
async def test_get_environment(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import get_environment
    
    mock_data = {"Id": 1, "Name": "local", "hawserToken": "secret"}
    
    with respx.mock:
        respx.get("http://dockhand.test/api/environments/1").mock(return_value=Response(200, json=mock_data))
        
        result = await get_environment(environment_id=1, ctx=mock_ctx)
        
        assert result["Id"] == 1
        assert "hawserToken" not in result

@pytest.mark.asyncio
async def test_create_environment_advanced(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import create_environment
    with respx.mock:
        route = respx.post('http://dockhand.test/api/environments').mock(
            return_value=Response(200, json={'id': 2, 'name': 'Edge Node'})
        )
        
        result = await create_environment(
            name='Edge Node',
            connection_type='hawser-edge',
            ctx=mock_ctx,
            protocol='https',
            tls_skip_verify=True,
            icon='server',
            hawser_token='secret-token',
            labels=['prod', 'edge'],
            collect_metrics=False
        )
        assert route.called
        import json
        payload = json.loads(route.calls.last.request.content)
        assert payload['name'] == 'Edge Node'
        assert payload['connectionType'] == 'hawser-edge'
        assert payload['protocol'] == 'https'
        assert payload['tlsSkipVerify'] is True
        assert payload['icon'] == 'server'
        assert payload['hawserToken'] == 'secret-token'
        assert payload['labels'] == ['prod', 'edge']
        assert payload['collectMetrics'] is False
        assert result['name'] == 'Edge Node'

@pytest.mark.asyncio
async def test_update_environment_advanced(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import update_environment
    with respx.mock:
        route = respx.put('http://dockhand.test/api/environments/1').mock(
            return_value=Response(200, json={'id': 1, 'name': 'Updated'})
        )
        
        result = await update_environment(
            environment_id=1,
            ctx=mock_ctx,
            tls_ca='-----BEGIN CERTIFICATE-----...',
            port=2376
        )
        assert route.called
        import json
        payload = json.loads(route.calls.last.request.content)
        assert payload['tlsCa'] == '-----BEGIN CERTIFICATE-----...'
        assert payload['port'] == 2376


@pytest.mark.asyncio
async def test_environment_update_check_settings(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.environments import (
        get_environment_update_check_settings,
        update_environment_update_check_settings,
    )
    with respx.mock:
        get_route = respx.get("http://dockhand.test/api/environments/1/update-check").mock(
            return_value=Response(
                200,
                json={
                    "settings": {
                        "enabled": True,
                        "cron": "0 4 * * *",
                        "autoUpdate": False,
                        "minimumReleaseAgeHours": 48,
                        "minimumReleaseAgeOverride": True,
                    }
                },
            )
        )
        post_route = respx.post("http://dockhand.test/api/environments/1/update-check").mock(
            return_value=Response(200, json={"success": True})
        )

        res = await get_environment_update_check_settings(environment_id=1, ctx=mock_ctx)
        assert get_route.called
        assert res["settings"]["minimumReleaseAgeHours"] == 48

        up = await update_environment_update_check_settings(
            environment_id=1,
            ctx=mock_ctx,
            enabled=True,
            minimum_release_age_hours=24,
            minimum_release_age_override=True,
        )
        assert post_route.called
        payload = json.loads(post_route.calls.last.request.content)
        assert payload["minimumReleaseAgeHours"] == 24
        assert payload["minimumReleaseAgeOverride"] is True
        assert up["success"] is True


@pytest.mark.asyncio
async def test_environment_reports(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.environments import (
        get_environment_report,
        get_environment_report_settings,
        update_environment_report_settings,
    )
    with respx.mock:
        rep_route = respx.get("http://dockhand.test/api/environments/report?format=json&env=1").mock(
            return_value=Response(200, json={"environments": [{"id": 1, "name": "local"}]})
        )
        get_set_route = respx.get("http://dockhand.test/api/environments/1/report").mock(
            return_value=Response(200, json={"settings": {"enabled": False, "format": "pdf"}})
        )
        post_set_route = respx.post("http://dockhand.test/api/environments/1/report").mock(
            return_value=Response(200, json={"success": True})
        )

        rep = await get_environment_report(ctx=mock_ctx, environment_id=1, format="json")
        assert rep_route.called
        assert rep["environments"][0]["id"] == 1

        settings = await get_environment_report_settings(environment_id=1, ctx=mock_ctx)
        assert get_set_route.called
        assert settings["settings"]["format"] == "pdf"

        saved = await update_environment_report_settings(
            environment_id=1,
            ctx=mock_ctx,
            enabled=True,
            cron="0 6 1 * *",
            format="csv",
            notification_id=3,
        )
        assert post_set_route.called
        payload = json.loads(post_set_route.calls.last.request.content)
        assert payload["notificationId"] == 3
        assert payload["format"] == "csv"
        assert saved["success"] is True


@pytest.mark.asyncio
async def test_delete_and_test_environment_and_strip_creds(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import (
        create_environment,
        update_environment,
        delete_environment,
        test_environment,
    )
    with respx.mock:
        respx.post("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json={"id": 3, "tlsKey": "priv_key", "hawserToken": "tok"})
        )
        respx.put("http://dockhand.test/api/environments/3").mock(
            return_value=Response(200, json={"id": 3, "tlsKey": "priv_key", "hawserToken": "tok"})
        )
        respx.delete("http://dockhand.test/api/environments/3").mock(
            return_value=Response(200, json={"deleted": True})
        )
        respx.post("http://dockhand.test/api/environments/3/test").mock(
            return_value=Response(200, json={"reachable": True})
        )

        created = await create_environment(
            name="direct-tls",
            connection_type="direct",
            ctx=mock_ctx,
            host="10.0.0.5",
            port=2376,
            tls_ca="ca",
            tls_cert="cert",
            tls_key="priv_key",
        )
        assert "tlsKey" not in created
        assert "hawserToken" not in created

        updated = await update_environment(
            environment_id=3,
            ctx=mock_ctx,
            name="direct-tls-2",
            connection_type="direct",
            host="10.0.0.6",
            protocol="https",
            socket_path="/var/run/docker.sock",
            tls_cert="cert",
            tls_key="priv_key",
            tls_skip_verify=False,
            hawser_token="tok",
            icon="server",
            labels=["prod"],
            collect_activity=True,
            collect_metrics=True,
        )
        assert "tlsKey" not in updated
        assert "hawserToken" not in updated

        assert (await test_environment(3, mock_ctx))["reachable"] is True
        assert (await delete_environment(3, mock_ctx))["deleted"] is True


@pytest.mark.asyncio
async def test_environments_non_dict_and_non_list_fallbacks(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import _strip_environment_credentials, list_environments

    assert _strip_environment_credentials("raw") == "raw"  # type: ignore[arg-type]

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json={"unexpected": True})
        )
        res = await list_environments(ctx=mock_ctx)
        assert res == {"environments": {"unexpected": True}}


@pytest.mark.asyncio
async def test_environment_build_cache_prune_settings_and_trigger(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.environments import (
        get_environment_build_cache_prune_settings,
        update_environment_build_cache_prune_settings,
        trigger_environment_build_cache_prune,
    )

    with respx.mock:
        get_route = respx.get("http://dockhand.test/api/environments/1/build-cache-prune").mock(
            return_value=Response(
                200,
                json={"settings": {"enabled": False, "cronExpression": "0 3 * * 0", "pruneMode": "dangling"}},
            )
        )
        post_route = respx.post("http://dockhand.test/api/environments/1/build-cache-prune").mock(
            return_value=Response(
                200,
                json={"success": True, "settings": {"enabled": True, "cronExpression": "0 4 * * 0", "pruneMode": "all"}},
            )
        )
        put_route = respx.put("http://dockhand.test/api/environments/1/build-cache-prune").mock(
            return_value=Response(200, json={"success": True})
        )

        got = await get_environment_build_cache_prune_settings(environment_id=1, ctx=mock_ctx)
        assert get_route.called
        assert got["settings"]["pruneMode"] == "dangling"

        saved = await update_environment_build_cache_prune_settings(
            environment_id=1,
            ctx=mock_ctx,
            enabled=True,
            cron_expression="0 4 * * 0",
            prune_mode="All",
            until=" 336h ",
            reserved_space="2g",
        )
        assert post_route.called
        assert saved["success"] is True
        body = json.loads(post_route.calls.last.request.content)
        assert body == {
            "enabled": True,
            "cronExpression": "0 4 * * 0",
            "pruneMode": "all",
            "until": "336h",
            "reservedSpace": 2 * 1024**3,
        }

        # Partial update preserves existing enabled schedule instead of resetting to defaults
        respx.get("http://dockhand.test/api/environments/1/build-cache-prune").mock(
            return_value=Response(
                200,
                json={
                    "settings": {
                        "enabled": True,
                        "cronExpression": "0 4 * * 0",
                        "pruneMode": "all",
                        "until": "336h",
                    }
                },
            )
        )
        await update_environment_build_cache_prune_settings(
            environment_id=1,
            ctx=mock_ctx,
            until="24h",
        )
        partial_body = json.loads(post_route.calls.last.request.content)
        assert partial_body == {
            "enabled": True,
            "cronExpression": "0 4 * * 0",
            "pruneMode": "all",
            "until": "24h",
        }

        # Explicitly clearing saved until and reservedSpace filters ('' or 0)
        respx.get("http://dockhand.test/api/environments/1/build-cache-prune").mock(
            return_value=Response(
                200,
                json={
                    "settings": {
                        "enabled": True,
                        "cronExpression": "0 4 * * 0",
                        "pruneMode": "all",
                        "until": "24h",
                        "reservedSpace": 1073741824,
                    }
                },
            )
        )
        await update_environment_build_cache_prune_settings(
            environment_id=1,
            ctx=mock_ctx,
            until="",
            reserved_space=0,
        )
        cleared_body = json.loads(post_route.calls.last.request.content)
        assert cleared_body == {
            "enabled": True,
            "cronExpression": "0 4 * * 0",
            "pruneMode": "all",
        }

        await update_environment_build_cache_prune_settings(
            environment_id=1,
            ctx=mock_ctx,
            reserved_space="   ",
        )
        cleared_str_body = json.loads(post_route.calls.last.request.content)
        assert cleared_str_body == {
            "enabled": True,
            "cronExpression": "0 4 * * 0",
            "pruneMode": "all",
            "until": "24h",
        }

        triggered = await trigger_environment_build_cache_prune(environment_id=1, ctx=mock_ctx)
        assert put_route.called
        assert triggered["success"] is True

    from dockhand_mcp.tools import get_tool_annotations
    assert get_tool_annotations("update_environment_build_cache_prune_settings").destructiveHint is True
    assert get_tool_annotations("trigger_environment_build_cache_prune").destructiveHint is True

    with pytest.raises(ValueError, match="Invalid prune_mode"):
        await update_environment_build_cache_prune_settings(
            environment_id=1, ctx=mock_ctx, prune_mode="invalid"
        )
    with pytest.raises(ValueError, match="Invalid memory value"):
        await update_environment_build_cache_prune_settings(
            environment_id=1, ctx=mock_ctx, reserved_space=-1
        )


@pytest.mark.asyncio
async def test_build_cache_prune_fastmcp_rejects_boolean_reserved_space():
    from mcp.server.fastmcp import FastMCP
    from mcp.server.fastmcp.exceptions import ToolError
    from dockhand_mcp.tools import register_all_tools

    mcp = FastMCP("test-build-cache-strict")
    register_all_tools(mcp, read_only=False)

    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, json={})
        with pytest.raises(ToolError):
            await mcp.call_tool(
                "update_environment_build_cache_prune_settings",
                {"environment_id": 1, "reserved_space": False},
            )
        assert not route.called



