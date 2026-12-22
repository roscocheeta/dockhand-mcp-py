"""
Unit and contract tests for Dockhand backup & restore tools (dockhand_mcp/tools/backups.py).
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
async def test_backup_destinations_full_lifecycle_and_redaction(mock_client, mock_ctx):
    from dockhand_mcp.tools.backups import (
        list_backup_destinations,
        get_backup_destination,
        create_backup_destination,
        update_backup_destination,
        delete_backup_destination,
        init_backup_destination,
        test_backup_destination,
        verify_backup_destination,
        run_backup_destination_task,
        rotate_backup_destination_key,
        _compact_destination,
    )
    from dockhand_mcp.tools import get_tool_annotations

    # Verify strict MCP annotations
    assert get_tool_annotations("list_backup_destinations").readOnlyHint is True
    assert get_tool_annotations("get_backup_destination").readOnlyHint is True
    assert get_tool_annotations("delete_backup_destination").destructiveHint is True
    assert get_tool_annotations("run_backup_destination_task").destructiveHint is True
    assert get_tool_annotations("rotate_backup_destination_key").destructiveHint is True

    assert _compact_destination("raw-dest") == "raw-dest"

    secret_dest = {
        "id": 1,
        "name": "s3-prod",
        "repository": "s3:https://s3.example.com/backups",
        "password": "repo-secret-password",
        "sshPrivateKey": "-----BEGIN OPENSSH PRIVATE KEY-----",
        "tlsClientCert": "-----BEGIN CERTIFICATE-----",
        "envVars": {
            "AWS_ACCESS_KEY_ID": "AKIA_SECRET",
            "AWS_SECRET_ACCESS_KEY": "super-secret-s3-key",
            "B2_ACCOUNT_KEY": "super-secret-b2-key",
            "DOCKER_AUTH_CONFIG": '{"auths":{"registry.example":{"auth":"dummy"}}}',
            "AWS_REGION": "ap-southeast-2",
        },
        "testStatus": "ok",
        "initialized": True,
    }

    with respx.mock:
        respx.get("http://dockhand.test/api/backup/destinations").mock(
            side_effect=[
                Response(200, json={"destinations": [secret_dest, {"id": 2, "name": "local-nas", "repository": "/mnt/nas"}]}),
                Response(200, json={"unexpected": True, "password": "leak"}),
            ]
        )
        respx.get("http://dockhand.test/api/backup/destinations/1").mock(
            return_value=Response(200, json=secret_dest)
        )
        create_route = respx.post("http://dockhand.test/api/backup/destinations").mock(
            return_value=Response(200, json=secret_dest)
        )
        update_route = respx.put("http://dockhand.test/api/backup/destinations/1").mock(
            return_value=Response(200, json=secret_dest)
        )
        del_route = respx.delete("http://dockhand.test/api/backup/destinations/1").mock(
            return_value=Response(200, json={"deleted": True})
        )
        init_route = respx.post("http://dockhand.test/api/backup/destinations/1/init").mock(
            return_value=Response(200, json={"initialized": True})
        )
        saved_test_route = respx.post("http://dockhand.test/api/backup/destinations/1/test").mock(
            return_value=Response(200, json={"success": True})
        )
        inline_test_route = respx.post("http://dockhand.test/api/backup/destinations/test").mock(
            return_value=Response(200, json={"success": True, "password": "never-echo"})
        )
        verify_route = respx.post("http://dockhand.test/api/backup/destinations/1/verify").mock(
            return_value=Response(
                200,
                text='data: {"output": "verifying 10%"}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        task_route = respx.post("http://dockhand.test/api/backup/destinations/1/task").mock(
            return_value=Response(200, json={"success": True, "task": "check"})
        )
        rotate_route = respx.post("http://dockhand.test/api/backup/destinations/1/rotate-key").mock(
            return_value=Response(200, json={"success": True, "newPassword": "never-echo"})
        )

        # List with wildcard search + pagination
        listed = await list_backup_destinations(ctx=mock_ctx, search="*prod*", limit=10)
        assert listed["total"] == 1
        assert listed["items"][0]["name"] == "s3-prod"
        assert "password" not in listed["items"][0]

        # Non-list fallback still redacts
        fallback = await list_backup_destinations(ctx=mock_ctx)
        assert fallback["password"] == "***REDACTED***"

        # Get redacts all secret fields & envVars while keeping non-secret AWS_REGION
        fetched = await get_backup_destination(1, ctx=mock_ctx)
        assert fetched["password"] == "***REDACTED***"
        assert fetched["sshPrivateKey"] == "***REDACTED***"
        assert fetched["tlsClientCert"] == "***REDACTED***"
        assert fetched["envVars"]["AWS_ACCESS_KEY_ID"] == "***REDACTED***"
        assert fetched["envVars"]["AWS_SECRET_ACCESS_KEY"] == "***REDACTED***"
        assert fetched["envVars"]["B2_ACCOUNT_KEY"] == "***REDACTED***"
        assert fetched["envVars"]["DOCKER_AUTH_CONFIG"] == "***REDACTED***"
        assert fetched["envVars"]["AWS_REGION"] == "ap-southeast-2"

        # Create & Update forward optional fields and redact responses
        created = await create_backup_destination(
            name="s3-prod",
            repository="s3:https://s3.example.com/backups",
            ctx=mock_ctx,
            password="pw",
            env_vars={"AWS_REGION": "ap-southeast-2"},
            flags=["--verbose"],
            backup_flags=["--one-file-system"],
            restore_flags=["--verify"],
            host_path="/mnt/data",
            cacert="ca-pem",
            tls_client_cert="cert-pem",
            ssh_private_key="ssh-key",
            ssh_known_hosts="known-hosts",
            policies={"prune": "0 4 * * 0"},
        )
        assert create_route.called
        assert created["password"] == "***REDACTED***"

        updated = await update_backup_destination(1, ctx=mock_ctx, name="s3-prod-v2", password="newpw")
        assert update_route.called
        assert updated["password"] == "***REDACTED***"

        # Init, saved test, inline test, verify (SSE), task, rotate-key, delete
        assert (await init_backup_destination(1, ctx=mock_ctx))["initialized"] is True
        assert init_route.called

        assert (await test_backup_destination(ctx=mock_ctx, destination_id=1))["success"] is True
        assert saved_test_route.called

        inline_res = await test_backup_destination(
            ctx=mock_ctx,
            destination_id=1,
            repository="sftp:user@host:/repo",
            password="pw",
            ssh_private_key="key",
        )
        assert inline_test_route.called
        assert inline_res["password"] == "***REDACTED***"

        ver = await verify_backup_destination(1, ctx=mock_ctx, data_subset="10%")
        assert verify_route.called
        assert ver["success"] is True
        assert json.loads(verify_route.calls.last.request.content) == {"dataSubset": "10%"}

        tsk = await run_backup_destination_task(1, "Check", ctx=mock_ctx)
        assert task_route.called
        assert tsk["success"] is True

        rot = await rotate_backup_destination_key(1, "old-pw", "new-pw", ctx=mock_ctx)
        assert rotate_route.called
        assert rot["newPassword"] == "***REDACTED***"

        deleted = await delete_backup_destination(1, ctx=mock_ctx)
        assert del_route.called
        assert deleted["deleted"] is True

    # Validation edge cases
    with pytest.raises(ValueError, match="Invalid 'destination_id'"):
        await get_backup_destination(0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="'name'"):
        await create_backup_destination(" ", "s3:x", ctx=mock_ctx)
    with pytest.raises(ValueError, match="At least one field"):
        await update_backup_destination(1, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Provide either"):
        await test_backup_destination(ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid task"):
        await run_backup_destination_task(1, "drop-db", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'new_password'"):
        await rotate_backup_destination_key(1, "old", " ", ctx=mock_ctx)


@pytest.mark.asyncio
async def test_backup_configs_lifecycle(mock_client, mock_ctx):
    from dockhand_mcp.tools.backups import (
        list_backup_configs,
        get_backup_config,
        create_backup_config,
        update_backup_config,
        delete_backup_config,
        run_backup_config,
        stop_backup_config,
        _compact_config,
    )

    assert _compact_config("raw-cfg") == "raw-cfg"

    cfg_payload = {
        "id": 10,
        "destinationId": 1,
        "environmentId": 1,
        "type": "stack",
        "targetName": "media-stack",
        "enabled": True,
        "allVolumes": True,
        "stopBeforeBackup": False,
        "schedule": "0 2 * * *",
    }

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        list_route = respx.get(
            "http://dockhand.test/api/backup/configs?env=1&type=stack&target=media-stack"
        ).mock(return_value=Response(200, json={"configs": [cfg_payload]}))
        list_fallback = respx.get("http://dockhand.test/api/backup/configs").mock(
            return_value=Response(200, json={"unexpected": True})
        )
        respx.get("http://dockhand.test/api/backup/configs/10").mock(
            return_value=Response(200, json=cfg_payload)
        )
        create_route = respx.post("http://dockhand.test/api/backup/configs").mock(
            return_value=Response(200, json=cfg_payload)
        )
        update_route = respx.put("http://dockhand.test/api/backup/configs/10").mock(
            return_value=Response(200, json=cfg_payload)
        )
        del_route = respx.delete("http://dockhand.test/api/backup/configs/10?deleteSnapshots=true").mock(
            return_value=Response(200, json={"deleted": True})
        )
        run_route = respx.post("http://dockhand.test/api/backup/configs/10/run").mock(
            return_value=Response(
                200,
                text='data: {"output": "backup complete"}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        stop_route = respx.post("http://dockhand.test/api/backup/configs/10/stop").mock(
            return_value=Response(200, json={"stopped": True})
        )

        listed = await list_backup_configs(
            ctx=mock_ctx,
            environment_id=1,
            target_type="Stack",
            target=" media-stack ",
            search="media-*",
            limit=5,
        )
        assert list_route.called
        assert listed["total"] == 1
        assert listed["items"][0]["targetName"] == "media-stack"

        assert await list_backup_configs(ctx=mock_ctx) == {"unexpected": True}
        assert list_fallback.called

        assert (await get_backup_config(10, ctx=mock_ctx))["id"] == 10

        created = await create_backup_config(
            destination_id=1,
            target_name="media-stack",
            target_type="stack",
            ctx=mock_ctx,
            selected_volumes=["vol1"],
            schedule="0 2 * * *",
            retention={"keepDaily": 7},
            options={"networkMode": "backup-net"},
            tags=["prod"],
        )
        assert create_route.called
        assert created["id"] == 10
        assert json.loads(create_route.calls.last.request.content)["options"] == {"networkMode": "backup-net"}

        updated = await update_backup_config(10, ctx=mock_ctx, destination_id=2, enabled=False)
        assert update_route.called
        assert updated["id"] == 10

        ran = await run_backup_config(10, ctx=mock_ctx)
        assert run_route.called
        assert ran["success"] is True

        stopped = await stop_backup_config(10, ctx=mock_ctx)
        assert stop_route.called
        assert stopped["stopped"] is True

        deleted = await delete_backup_config(10, ctx=mock_ctx, delete_snapshots=True)
        assert del_route.called
        assert deleted["deleted"] is True

    with pytest.raises(ValueError, match="Invalid target_type"):
        await list_backup_configs(ctx=mock_ctx, target_type="pod")
    with pytest.raises(ValueError, match="At least one field"):
        await update_backup_config(10, ctx=mock_ctx)


@pytest.mark.asyncio
async def test_backup_snapshots_restore_and_helpers(mock_client, mock_ctx):
    from dockhand_mcp.tools.backups import (
        list_backup_snapshots,
        delete_backup_snapshot,
        batch_delete_backup_snapshots,
        browse_backup_snapshot,
        get_backup_snapshot_metadata,
        dump_backup_snapshot_file,
        diff_backup_snapshots,
        get_backup_instance_id,
        get_backup_stack_path,
        list_backup_stack_dir,
        preview_backup_restore,
        restore_backup,
        stop_backup_restore,
        _compact_snapshot,
    )

    assert _compact_snapshot("raw-snap") == "raw-snap"

    snap_item = {"id": "abcdef1234567890", "short_id": "abcdef12", "time": "2026-12-22T00:00:00Z", "paths": ["/data"]}

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        respx.get(
            "http://dockhand.test/api/backup/snapshots?configId=10&destinationId=1&allDestinations=true"
        ).mock(return_value=Response(200, json={"snapshots": [snap_item, snap_item]}))
        respx.get("http://dockhand.test/api/backup/snapshots").mock(
            side_effect=[
                Response(200, json=[snap_item]),
                Response(200, json={"unexpected": True}),
            ]
        )
        del_snap = respx.delete("http://dockhand.test/api/backup/snapshots/abcdef12?destinationId=1&env=1").mock(
            return_value=Response(200, json={"deleted": True})
        )
        batch_del = respx.post("http://dockhand.test/api/backup/snapshots/batch-delete").mock(
            return_value=Response(200, json={"deleted": 2})
        )
        browse_route = respx.get(
            "http://dockhand.test/api/backup/snapshots/abcdef12/browse?destinationId=1&path=%2Fdata&env=1"
        ).mock(return_value=Response(200, json={"entries": [{"name": "a"}, {"name": "b"}]}))
        meta_route = respx.get("http://dockhand.test/api/backup/snapshots/abcdef12/metadata?destinationId=1").mock(
            return_value=Response(200, json={"stack": "media", "password": "leaked"})
        )
        dump_env = respx.get(
            "http://dockhand.test/api/backup/snapshots/abcdef12/dump?destinationId=1&path=%2Fstack%2F.env&type=file"
        ).mock(return_value=Response(200, content=b"DB_PASSWORD=topsecret\nAPP_PORT=8080\n"))
        dump_big = respx.get(
            "http://dockhand.test/api/backup/snapshots/abcdef12/dump?destinationId=1&path=%2Fdata%2Freadme.txt"
        ).mock(return_value=Response(200, content=b"A" * 200))
        diff_route = respx.get(
            "http://dockhand.test/api/backup/snapshots/diff?destinationId=1&snapshotA=snapA&snapshotB=snapB"
        ).mock(return_value=Response(200, json=[{"path": "/a", "modifier": "+"}]))
        respx.get("http://dockhand.test/api/backup/instance").mock(
            return_value=Response(200, json={"instanceId": "inst-123"})
        )
        respx.get("http://dockhand.test/api/backup/stack-path?target=media&env=1").mock(
            return_value=Response(200, json={"path": "/opt/stacks/media"})
        )
        respx.get("http://dockhand.test/api/backup/stack-dir-listing?target=media&env=1").mock(
            return_value=Response(200, json={"unexpected": True})
        )
        prev_route = respx.post("http://dockhand.test/api/backup/restore/preview").mock(
            return_value=Response(200, json={"targets": ["/opt/stacks/media"], "password": "secret"})
        )
        restore_route = respx.post("http://dockhand.test/api/backup/restore").mock(
            return_value=Response(
                200,
                text='data: {"output": "restored"}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        stop_restore_route = respx.post("http://dockhand.test/api/backup/restore/stop").mock(
            return_value=Response(200, json={"stopped": True})
        )

        # Snapshots list: dict envelope, bare list, and unexpected fallback
        snaps_dict = await list_backup_snapshots(
            ctx=mock_ctx, config_id=10, destination_id=1, all_destinations=True, limit=1, offset=0
        )
        assert snaps_dict["total"] == 2
        assert snaps_dict["hasMore"] is True
        assert len(snaps_dict["snapshots"]) == 1

        snaps_list = await list_backup_snapshots(ctx=mock_ctx, limit=5)
        assert snaps_list["total"] == 1
        assert await list_backup_snapshots(ctx=mock_ctx) == {"unexpected": True}

        # Delete & batch-delete
        assert (await delete_backup_snapshot("abcdef12", 1, ctx=mock_ctx, environment_id=1))["deleted"] is True
        assert del_snap.called
        assert (await batch_delete_backup_snapshots(1, ["s1", "s2"], ctx=mock_ctx))["deleted"] == 2
        assert batch_del.called

        # Browse, metadata (redacted), dump (env redacted + truncated binary/text), diff
        browsed = await browse_backup_snapshot("abcdef12", 1, ctx=mock_ctx, path="/data", environment_id=1, limit=1)
        assert browse_route.called
        assert browsed["total"] == 2
        assert len(browsed["entries"]) == 1

        meta = await get_backup_snapshot_metadata("abcdef12", 1, ctx=mock_ctx)
        assert meta_route.called
        assert meta["password"] == "***REDACTED***"

        dumped_env = await dump_backup_snapshot_file("abcdef12", 1, "/stack/.env", ctx=mock_ctx, file_type="file")
        assert dump_env.called
        assert "topsecret" not in dumped_env["content"]
        assert "***REDACTED***" in dumped_env["content"]
        assert "APP_PORT=8080" in dumped_env["content"]

        dumped_trunc = await dump_backup_snapshot_file("abcdef12", 1, "/data/readme.txt", ctx=mock_ctx, max_bytes=50)
        assert dump_big.called
        assert dumped_trunc["truncated"] is True
        assert dumped_trunc["bytesReturned"] == 50
        assert dumped_trunc["maxBytes"] == 50

        diffed = await diff_backup_snapshots(1, "snapA", "snapB", ctx=mock_ctx, limit=10)
        assert diff_route.called
        assert diffed["total"] == 1

        # Instance, stack path, stack dir listing
        assert (await get_backup_instance_id(ctx=mock_ctx))["instanceId"] == "inst-123"
        assert (await get_backup_stack_path("media", ctx=mock_ctx))["path"] == "/opt/stacks/media"
        assert await list_backup_stack_dir("media", ctx=mock_ctx) == {"unexpected": True}

        # Preview restore, restore (SSE), stop restore
        prev = await preview_backup_restore(
            1, "abcdef12", ctx=mock_ctx, mode="in-place", target_type="stack", target_name="media"
        )
        assert prev_route.called
        assert prev["password"] == "***REDACTED***"

        restored = await restore_backup(
            1,
            "abcdef12",
            ctx=mock_ctx,
            mode="in-place",
            target_type="stack",
            confirm_overwrite=True,
            keep_git_link=True,
        )
        assert restore_route.called
        assert restored["success"] is True
        assert json.loads(restore_route.calls.last.request.content)["keepGitLink"] is True

        stopped = await stop_backup_restore(ctx=mock_ctx, snapshot_id="abcdef12", environment_id=1)
        assert stop_restore_route.called
        assert stopped["stopped"] is True

    # Validation guardrails
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await list_backup_snapshots(ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await list_backup_snapshots(ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="non-empty list"):
        await batch_delete_backup_snapshots(1, [], ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await browse_backup_snapshot("s1", 1, ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await browse_backup_snapshot("s1", 1, ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="Invalid 'max_bytes'"):
        await dump_backup_snapshot_file("s1", 1, "/a", ctx=mock_ctx, max_bytes=0)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await diff_backup_snapshots(1, "a", "b", ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await diff_backup_snapshots(1, "a", "b", ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await list_backup_stack_dir("media", ctx=mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await list_backup_stack_dir("media", ctx=mock_ctx, offset=-1)
