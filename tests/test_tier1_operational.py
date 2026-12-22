"""
Unit tests for Tier 1 operational API tools:
- Schedules management & execution history (misc.py)
- Volume browser & cloning (volumes.py)
- Network connect / disconnect (networks.py)
- Disk usage, container sizes & batch updates (system.py, containers.py)
- Environment settings siblings (environments.py)
- General, scanner & semver settings (misc.py, security.py)
- Dockhand self-update (system.py)
"""

import json
import pytest
import respx
from httpx import Response


class MockContext:
    def __init__(self, client):
        class LifespanContext:
            def __init__(self, c):
                self.lifespan_context = {"dockhand": c}

        self.request_context = LifespanContext(client)


@pytest.fixture
def mock_ctx(mock_client):
    return MockContext(mock_client)


@pytest.mark.asyncio
async def test_volumes_browse_content_release_and_clone(mock_client, mock_ctx):
    from dockhand_mcp.tools.volumes import (
        browse_volume,
        get_volume_file_content,
        release_volume_browser,
        clone_volume,
    )
    from dockhand_mcp.tools import get_tool_annotations

    assert get_tool_annotations("browse_volume").readOnlyHint is True
    assert get_tool_annotations("get_volume_file_content").readOnlyHint is True

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse?env=1&path=%2Fetc").mock(
            side_effect=[
                Response(200, json={"entries": [{"name": "a"}, {"name": "b"}]}),
                Response(200, json=[{"name": "x"}, {"name": "y"}]),
                Response(200, json={"unexpected": True}),
            ]
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse/content?env=1&path=%2F.env").mock(
            return_value=Response(200, json={"content": "DB_PASSWORD=volsecret\nAPP_MODE=prod\n" + ("Z" * 100)})
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse/content?env=1&path=%2Freadme.txt").mock(
            return_value=Response(200, text="hello volume")
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse/content?env=1&path=%2Fconfig.json").mock(
            return_value=Response(
                200,
                json={"content": '{"API_TOKEN":"json_secret_tok","padding":"' + ("P" * 200) + '"}'},
            )
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse/content?env=1&path=%2Fconfig.yaml").mock(
            return_value=Response(200, json={"content": "API_TOKEN: root_yaml_secret\nAPP_MODE: prod\n"})
        )
        respx.get("http://dockhand.test/api/volumes/app-data/browse/content?env=1&path=%2Futf8.txt").mock(
            return_value=Response(200, text="ééé")
        )
        rel_route = respx.post("http://dockhand.test/api/volumes/app-data/browse/release?env=1").mock(
            return_value=Response(200, json={"released": True})
        )
        clone_route = respx.post("http://dockhand.test/api/volumes/app-data/clone?env=1").mock(
            return_value=Response(200, json={"cloned": True, "name": "app-data-copy"})
        )

        # Browse dict entries, bare list, and unexpected fallback
        b1 = await browse_volume("app-data", ctx=mock_ctx, path="/etc", limit=1)
        assert b1["total"] == 2 and len(b1["entries"]) == 1 and b1["hasMore"] is True
        b2 = await browse_volume("app-data", ctx=mock_ctx, path="/etc", limit=1)
        assert b2["total"] == 2 and len(b2["items"]) == 1
        assert await browse_volume("app-data", ctx=mock_ctx, path="/etc") == {"unexpected": True}

        # Volume file content: truncated + .env redacted, and plain text
        c1 = await get_volume_file_content("app-data", "/.env", ctx=mock_ctx, max_bytes=60)
        assert c1["truncated"] is True and c1["maxBytes"] == 60
        assert "volsecret" not in c1["content"] and "***REDACTED***" in c1["content"]

        c2 = await get_volume_file_content("app-data", "/readme.txt", ctx=mock_ctx)
        assert c2["truncated"] is False and c2["content"] == "hello volume"

        # JSON redacted BEFORE truncation even when closing brace is past max_bytes
        c_json = await get_volume_file_content("app-data", "/config.json", ctx=mock_ctx, max_bytes=40)
        assert c_json["truncated"] is True
        assert "json_secret_tok" not in c_json["content"]
        assert "***REDACTED***" in c_json["content"]

        # Root-level YAML secret redacted while preserving non-secret keys
        c_yaml = await get_volume_file_content("app-data", "/config.yaml", ctx=mock_ctx)
        assert "root_yaml_secret" not in c_yaml["content"]
        assert "***REDACTED***" in c_yaml["content"]
        assert "APP_MODE: prod" in c_yaml["content"]

        # Multi-byte UTF-8 truncation enforces byte limit cleanly without splitting a char
        c_utf8 = await get_volume_file_content("app-data", "/utf8.txt", ctx=mock_ctx, max_bytes=5)
        assert c_utf8["truncated"] is True
        assert c_utf8["content"] == "éé"
        assert len(c_utf8["content"].encode("utf-8")) <= 5

        assert (await release_volume_browser("app-data", ctx=mock_ctx))["released"] is True
        assert rel_route.called

        cl = await clone_volume("app-data", "app-data-copy", ctx=mock_ctx)
        assert clone_route.called and cl["name"] == "app-data-copy"

    # Validation edge cases
    with pytest.raises(ValueError, match="'name'"):
        await browse_volume(" ", ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await browse_volume("v", ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await browse_volume("v", ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="'name'"):
        await get_volume_file_content("", "/a", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'path'"):
        await get_volume_file_content("v", " ", ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'max_bytes'"):
        await get_volume_file_content("v", "/a", ctx=mock_ctx, max_bytes=0)
    with pytest.raises(ValueError, match="'name'"):
        await release_volume_browser("", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'name'"):
        await clone_volume("", "new", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'new_name'"):
        await clone_volume("old", " ", ctx=mock_ctx)


@pytest.mark.asyncio
async def test_networks_connect_and_disconnect(mock_client, mock_ctx):
    from dockhand_mcp.tools.networks import (
        connect_container_to_network,
        disconnect_container_from_network,
    )
    from dockhand_mcp.tools import get_tool_annotations

    assert get_tool_annotations("disconnect_container_from_network").destructiveHint is True

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        conn_route = respx.post("http://dockhand.test/api/networks/net1/connect?env=1").mock(
            return_value=Response(200, json={"connected": True})
        )
        disc_route = respx.post("http://dockhand.test/api/networks/net1/disconnect?env=1").mock(
            return_value=Response(200, json={"disconnected": True})
        )

        res1 = await connect_container_to_network("net1", "c1", ctx=mock_ctx, container_name="web")
        assert conn_route.called and res1["connected"] is True
        assert json.loads(conn_route.calls.last.request.content) == {"containerId": "c1", "containerName": "web"}

        res2 = await disconnect_container_from_network("net1", "c1", ctx=mock_ctx, container_name="web", force=True)
        assert disc_route.called and res2["disconnected"] is True
        assert json.loads(disc_route.calls.last.request.content) == {
            "containerId": "c1",
            "force": True,
            "containerName": "web",
        }

    with pytest.raises(ValueError, match="'network_id'"):
        await connect_container_to_network("", "c1", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'container_id'"):
        await connect_container_to_network("net1", " ", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'network_id'"):
        await disconnect_container_from_network("", "c1", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'container_id'"):
        await disconnect_container_from_network("net1", " ", ctx=mock_ctx)


@pytest.mark.asyncio
async def test_system_disk_self_update_and_container_sizes_batch(mock_client, mock_ctx):
    from dockhand_mcp.tools.system import (
        get_system_disk_usage,
        check_self_update,
        trigger_self_update,
        get_self_update_progress,
    )
    from dockhand_mcp.tools.containers import (
        get_container_sizes,
        batch_update_containers,
    )
    from dockhand_mcp.tools import get_tool_annotations

    assert get_tool_annotations("check_self_update").readOnlyHint is True
    assert get_tool_annotations("trigger_self_update").destructiveHint is True
    assert get_tool_annotations("batch_update_containers").destructiveHint is True

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        respx.get("http://dockhand.test/api/system/disk?env=1").mock(
            return_value=Response(200, json={"imagesSize": 500_000_000})
        )
        respx.get("http://dockhand.test/api/self-update/check").mock(
            return_value=Response(200, json={"updateAvailable": True, "latestVersion": "1.0.63"})
        )
        su_post = respx.post("http://dockhand.test/api/self-update").mock(
            return_value=Response(200, json={"updaterId": "upd-1"})
        )
        respx.get("http://dockhand.test/api/self-update/progress?id=upd-1").mock(
            return_value=Response(200, json={"logs": "API_TOKEN=secret_su\n" + ("L" * 100), "done": False})
        )
        respx.get("http://dockhand.test/api/containers/sizes?env=1").mock(
            side_effect=[
                Response(200, json=[{"name": "small", "sizeRootFs": 10}, {"name": "big", "sizeRootFs": 500}]),
                Response(200, json={"unexpected": True}),
            ]
        )
        bu_route = respx.post("http://dockhand.test/api/containers/batch-update-stream?env=1").mock(
            return_value=Response(
                200,
                text='data: {"output": "updated 2"}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )

        assert (await get_system_disk_usage(ctx=mock_ctx))["imagesSize"] == 500_000_000
        assert (await check_self_update(ctx=mock_ctx))["updateAvailable"] is True
        assert (await trigger_self_update(new_image="fnsys/dockhand:v1.0.63", ctx=mock_ctx))["updaterId"] == "upd-1"
        assert json.loads(su_post.calls.last.request.content) == {"newImage": "fnsys/dockhand:v1.0.63"}

        prog = await get_self_update_progress("upd-1", ctx=mock_ctx, max_log_bytes=40)
        assert prog["truncated"] is True
        assert "secret_su" not in prog["logs"] and "***REDACTED***" in prog["logs"]

        sizes = await get_container_sizes(ctx=mock_ctx, limit=1)
        assert sizes["total"] == 2 and sizes["items"][0]["name"] == "big"
        assert await get_container_sizes(ctx=mock_ctx) == {"unexpected": True}

        bu = await batch_update_containers(["c1", "c2"], ctx=mock_ctx, vulnerability_criteria="critical")
        assert bu_route.called and bu["success"] is True
        assert json.loads(bu_route.calls.last.request.content) == {
            "containerIds": ["c1", "c2"],
            "vulnerabilityCriteria": "critical",
        }

    with pytest.raises(ValueError, match="'update_id'"):
        await get_self_update_progress(" ", ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'max_log_bytes'"):
        await get_self_update_progress("upd-1", ctx=mock_ctx, max_log_bytes=0)
    with pytest.raises(ValueError, match="non-empty list"):
        await batch_update_containers([], ctx=mock_ctx)
    with pytest.raises(ValueError, match="non-empty string"):
        await batch_update_containers([" "], ctx=mock_ctx)


@pytest.mark.asyncio
async def test_environment_settings_siblings(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import (
        get_environment_image_prune_settings,
        update_environment_image_prune_settings,
        trigger_environment_image_prune,
        get_environment_disk_warning,
        update_environment_disk_warning,
        get_environment_timezone,
        update_environment_timezone,
        get_environment_remote_stacks_dir,
        update_environment_remote_stacks_dir,
        list_environment_notifications,
        attach_environment_notification,
        update_environment_notification,
        delete_environment_notification,
    )

    with respx.mock:
        respx.get("http://dockhand.test/api/environments/1/image-prune").mock(
            return_value=Response(
                200, json={"settings": {"enabled": True, "cronExpression": "0 3 * * 0", "pruneMode": "dangling"}}
            )
        )
        ip_post = respx.post("http://dockhand.test/api/environments/1/image-prune").mock(
            return_value=Response(200, json={"success": True})
        )
        ip_put = respx.put("http://dockhand.test/api/environments/1/image-prune").mock(
            return_value=Response(200, json={"success": True})
        )
        respx.get("http://dockhand.test/api/environments/1/disk-warning").mock(
            return_value=Response(200, json={"enabled": True, "threshold": 85})
        )
        dw_post = respx.post("http://dockhand.test/api/environments/1/disk-warning").mock(
            return_value=Response(200, json={"success": True})
        )
        respx.get("http://dockhand.test/api/environments/1/timezone").mock(
            return_value=Response(200, json={"timezone": "UTC"})
        )
        tz_post = respx.post("http://dockhand.test/api/environments/1/timezone").mock(
            return_value=Response(200, json={"timezone": "Australia/Brisbane"})
        )
        respx.get("http://dockhand.test/api/environments/1/remote-stacks-dir").mock(
            return_value=Response(200, json={"remoteStacksDir": "/opt/stacks"})
        )
        rsd_post = respx.post("http://dockhand.test/api/environments/1/remote-stacks-dir").mock(
            return_value=Response(200, json={"remoteStacksDir": ""})
        )
        respx.get("http://dockhand.test/api/environments/1/notifications").mock(
            return_value=Response(200, json=[{"id": 5, "webhookSecret": "leak"}])
        )
        en_post = respx.post("http://dockhand.test/api/environments/1/notifications").mock(
            return_value=Response(200, json={"id": 5, "enabled": True})
        )
        en_put = respx.put("http://dockhand.test/api/environments/1/notifications/5").mock(
            return_value=Response(200, json={"id": 5, "enabled": False})
        )
        en_del = respx.delete("http://dockhand.test/api/environments/1/notifications/5").mock(
            return_value=Response(200, json={"deleted": True})
        )

        assert (await get_environment_image_prune_settings(1, ctx=mock_ctx))["settings"]["pruneMode"] == "dangling"
        await update_environment_image_prune_settings(
            1, ctx=mock_ctx, enabled=False, cron_expression="0 4 * * 0", prune_mode="All"
        )
        assert json.loads(ip_post.calls.last.request.content) == {
            "enabled": False,
            "cronExpression": "0 4 * * 0",
            "pruneMode": "all",
        }
        assert (await trigger_environment_image_prune(1, ctx=mock_ctx))["success"] is True
        assert ip_put.called

        assert (await get_environment_disk_warning(1, ctx=mock_ctx))["threshold"] == 85
        await update_environment_disk_warning(1, ctx=mock_ctx, enabled=True, mode="percent", threshold=90, threshold_gb=50)
        assert json.loads(dw_post.calls.last.request.content) == {
            "enabled": True,
            "mode": "percent",
            "threshold": 90,
            "thresholdGb": 50,
        }

        assert (await get_environment_timezone(1, ctx=mock_ctx))["timezone"] == "UTC"
        assert (await update_environment_timezone("Australia/Brisbane", ctx=mock_ctx, environment_id=1))["timezone"] == "Australia/Brisbane"
        assert tz_post.called

        assert (await get_environment_remote_stacks_dir(1, ctx=mock_ctx))["remoteStacksDir"] == "/opt/stacks"
        assert (await update_environment_remote_stacks_dir("", ctx=mock_ctx, environment_id=1))["remoteStacksDir"] == ""
        assert rsd_post.called

        notifs = await list_environment_notifications(1, ctx=mock_ctx)
        assert notifs[0]["webhookSecret"] == "***REDACTED***"
        assert (await attach_environment_notification(5, ctx=mock_ctx, environment_id=1, event_types=["update"]))["enabled"] is True
        assert en_post.called
        assert (await update_environment_notification(5, ctx=mock_ctx, environment_id=1, enabled=False, event_types=["error"]))["enabled"] is False
        assert en_put.called
        assert (await delete_environment_notification(5, ctx=mock_ctx, environment_id=1))["deleted"] is True
        assert en_del.called

    with pytest.raises(ValueError, match="Invalid prune_mode"):
        await update_environment_image_prune_settings(1, ctx=mock_ctx, prune_mode="bad")
    with pytest.raises(ValueError, match="Invalid 'threshold'"):
        await update_environment_disk_warning(1, ctx=mock_ctx, threshold=101)
    with pytest.raises(ValueError, match="Invalid 'threshold_gb'"):
        await update_environment_disk_warning(1, ctx=mock_ctx, threshold_gb=0)
    with pytest.raises(ValueError, match="At least one"):
        await update_environment_disk_warning(1, ctx=mock_ctx)
    with pytest.raises(ValueError, match="'timezone'"):
        await update_environment_timezone(" ", ctx=mock_ctx, environment_id=1)
    with pytest.raises(ValueError, match="Invalid 'notification_id'"):
        await attach_environment_notification(0, ctx=mock_ctx, environment_id=1)
    with pytest.raises(ValueError, match="Invalid 'notification_id'"):
        await update_environment_notification(0, ctx=mock_ctx, environment_id=1, enabled=True)
    with pytest.raises(ValueError, match="Provide 'enabled'"):
        await update_environment_notification(5, ctx=mock_ctx, environment_id=1)
    with pytest.raises(ValueError, match="Invalid 'notification_id'"):
        await delete_environment_notification(0, ctx=mock_ctx, environment_id=1)


@pytest.mark.asyncio
async def test_schedules_general_semver_and_scanner_settings(mock_client, mock_ctx):
    from dockhand_mcp.tools.misc import (
        run_schedule,
        toggle_schedule,
        toggle_system_schedule,
        delete_schedule,
        list_schedule_executions,
        get_schedule_execution,
        delete_schedule_execution,
        get_schedule_settings,
        update_schedule_settings,
        get_general_settings,
        update_general_settings,
        get_semver_settings,
        update_semver_settings,
    )
    from dockhand_mcp.tools.security import (
        get_scanner_settings,
        update_scanner_settings,
        reset_scanner,
        clear_scanner_cache,
    )

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        respx.post("http://dockhand.test/api/schedules/git_stack_sync/3/run").mock(
            return_value=Response(200, json={"started": True})
        )
        respx.post("http://dockhand.test/api/schedules/git_stack_sync/3/toggle").mock(
            return_value=Response(200, json={"enabled": False})
        )
        respx.post("http://dockhand.test/api/schedules/system/event_cleanup/toggle").mock(
            return_value=Response(200, json={"enabled": True})
        )
        respx.delete("http://dockhand.test/api/schedules/git_stack_sync/3").mock(
            return_value=Response(200, json={"deleted": True})
        )
        execs_route = respx.get(
            "http://dockhand.test/api/schedules/executions?limit=25&offset=0&scheduleId=3&environmentId=1&scheduleType=git_stack_sync&status=failed&triggeredBy=cron&fromDate=2026-12-01&toDate=2026-12-22"
        ).mock(return_value=Response(200, json={"executions": [{"id": 99}], "total": 1}))
        respx.get("http://dockhand.test/api/schedules/executions/99").mock(
            return_value=Response(200, json={"id": 99, "logs": "API_KEY=leak_log\n" + ("E" * 100)})
        )
        respx.delete("http://dockhand.test/api/schedules/executions/99").mock(
            return_value=Response(200, json={"deleted": True})
        )
        respx.get("http://dockhand.test/api/schedules/settings").mock(
            return_value=Response(200, json={"hideSystemJobs": False})
        )
        respx.put("http://dockhand.test/api/schedules/settings").mock(
            return_value=Response(200, json={"hideSystemJobs": True})
        )
        respx.get("http://dockhand.test/api/settings/general").mock(
            return_value=Response(200, json={"confirmDestructive": True, "webhookSecret": "leak"})
        )
        respx.post("http://dockhand.test/api/settings/general").mock(
            return_value=Response(200, json={"confirmDestructive": False})
        )
        respx.get("http://dockhand.test/api/settings/semver").mock(
            return_value=Response(200, json={"enabled": True, "maxBump": "minor"})
        )
        sv_post = respx.post("http://dockhand.test/api/settings/semver").mock(
            return_value=Response(200, json={"enabled": True, "maxBump": "patch"})
        )
        respx.get("http://dockhand.test/api/settings/scanner?env=1&settingsOnly=true&checkUpdates=true").mock(
            return_value=Response(200, json={"scanner": "trivy"})
        )
        sc_post = respx.post("http://dockhand.test/api/settings/scanner").mock(
            return_value=Response(200, json={"scanner": "grype"})
        )
        respx.delete("http://dockhand.test/api/settings/scanner?env=1&removeImages=true&scanner=trivy").mock(
            return_value=Response(200, json={"reset": True})
        )
        respx.delete("http://dockhand.test/api/settings/scanner/cache").mock(
            return_value=Response(200, json={"cleared": True})
        )

        assert (await run_schedule("git_stack_sync", 3, ctx=mock_ctx))["started"] is True
        assert (await toggle_schedule("git_stack_sync", 3, ctx=mock_ctx))["enabled"] is False
        assert (await toggle_system_schedule("event_cleanup", ctx=mock_ctx))["enabled"] is True
        assert (await delete_schedule("git_stack_sync", 3, ctx=mock_ctx))["deleted"] is True

        execs = await list_schedule_executions(
            ctx=mock_ctx,
            schedule_type="git_stack_sync",
            schedule_id=3,
            environment_id=1,
            status="failed",
            triggered_by="cron",
            from_date="2026-12-01",
            to_date="2026-12-22",
        )
        assert execs_route.called and execs["total"] == 1

        ex = await get_schedule_execution(99, ctx=mock_ctx, max_log_bytes=40)
        assert ex["truncated"] is True
        assert "leak_log" not in ex["logs"] and "***REDACTED***" in ex["logs"]
        assert (await delete_schedule_execution(99, ctx=mock_ctx))["deleted"] is True

        assert (await get_schedule_settings(ctx=mock_ctx))["hideSystemJobs"] is False
        assert (await update_schedule_settings(True, ctx=mock_ctx))["hideSystemJobs"] is True

        gen = await get_general_settings(ctx=mock_ctx)
        assert gen["webhookSecret"] == "***REDACTED***"
        assert (await update_general_settings({"confirmDestructive": False}, ctx=mock_ctx))["confirmDestructive"] is False

        assert (await get_semver_settings(ctx=mock_ctx))["maxBump"] == "minor"
        await update_semver_settings(
            ctx=mock_ctx,
            enabled=True,
            max_bump="Patch",
            match_flavor=True,
            include_prerelease=False,
            reject_older_images=True,
        )
        assert json.loads(sv_post.calls.last.request.content) == {
            "enabled": True,
            "maxBump": "patch",
            "matchFlavor": True,
            "includePrerelease": False,
            "rejectOlderImages": True,
        }

        assert (await get_scanner_settings(1, ctx=mock_ctx, check_updates=True))["scanner"] == "trivy"
        assert (await update_scanner_settings(ctx=mock_ctx, environment_id=1, scanner="grype"))["scanner"] == "grype"
        assert sc_post.called
        assert (await reset_scanner(1, ctx=mock_ctx, scanner="Trivy", remove_images=True))["reset"] is True
        assert (await clear_scanner_cache(ctx=mock_ctx))["cleared"] is True

    # Validation edge cases
    with pytest.raises(ValueError, match="'schedule_type'"):
        await run_schedule("", 1, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'schedule_id'"):
        await run_schedule("t", 0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="'schedule_type'"):
        await toggle_schedule("", 1, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'schedule_id'"):
        await toggle_schedule("t", 0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="'schedule_id'"):
        await toggle_system_schedule("", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'schedule_type'"):
        await delete_schedule("", 1, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'schedule_id'"):
        await delete_schedule("t", 0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await list_schedule_executions(ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await list_schedule_executions(ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="Invalid 'execution_id'"):
        await get_schedule_execution(0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'max_log_bytes'"):
        await get_schedule_execution(1, ctx=mock_ctx, max_log_bytes=0)
    with pytest.raises(ValueError, match="Invalid 'execution_id'"):
        await delete_schedule_execution(0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="non-empty dictionary"):
        await update_general_settings({}, ctx=mock_ctx)
    with pytest.raises(ValueError, match="At least one"):
        await update_semver_settings(ctx=mock_ctx)
    with pytest.raises(ValueError, match="At least one"):
        await update_scanner_settings(ctx=mock_ctx, environment_id=1)
