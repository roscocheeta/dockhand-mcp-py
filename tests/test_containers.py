import pytest
import respx
from httpx import Response
from dockhand_mcp.client import DockhandClient
from mcp.server.fastmcp import Context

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
async def test_list_containers(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import list_containers
    
    # Dockhand returns lowercase keys natively
    mock_data = [
        {
            "id": "8bf78fa4451123a39f73c62a9bab2516290e9a967cf807357f1092e68d87d108",
            "name": "newrelic-logging",
            "image": "newrelic/newrelic-fluentbit-output:latest",
            "state": "running",
            "status": "Up 13 hours",
            "HostConfig": {"Memory": 1024} # This should be stripped
        }
    ]
    
    with respx.mock:
        route = respx.get("http://dockhand.test/api/containers?env=1").mock(return_value=Response(200, json=mock_data))
        
        result = await list_containers(environment_id=1, ctx=mock_ctx)
        
        # Verify the API was hit correctly
        assert route.called
        
        # Verify token efficiency logic worked
        assert len(result) == 1
        assert result[0]["Id"] == "8bf78fa44511" # Truncated
        assert result[0]["Name"] == "newrelic-logging"
        assert "HostConfig" not in result[0] # Stripped

@pytest.mark.asyncio
async def test_start_container(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import start_container
    
    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/my-container/start?env=1").mock(
            return_value=Response(204) # Usually empty 204 response
        )
        
        result = await start_container(environment_id=1, container_id="my-container", ctx=mock_ctx)
        
        assert route.called
        assert result is None or result == "" # 204 no content

@pytest.mark.asyncio
async def test_write_container_file_content(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import write_container_file_content
    with respx.mock:
        route = respx.put("http://dockhand.test/api/containers/my-container/files/content?env=1&path=/tmp/test.txt").mock(
            return_value=Response(200, json={"success": True})
        )
        result = await write_container_file_content(1, "my-container", "/tmp/test.txt", "hello", mock_ctx)
        assert route.called
        assert result["success"] is True

@pytest.mark.asyncio
async def test_delete_container_file(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import delete_container_file
    with respx.mock:
        route = respx.delete("http://dockhand.test/api/containers/my-container/files/delete?env=1&path=/tmp/test.txt").mock(
            return_value=Response(204)
        )
        result = await delete_container_file(1, "my-container", "/tmp/test.txt", mock_ctx)
        assert route.called


@pytest.mark.asyncio
async def test_create_container(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import create_container
    with respx.mock:
        route = respx.post('http://dockhand.test/api/containers?env=1').mock(
            return_value=Response(200, json={'success': True})
        )
        
        result = await create_container(
            environment_id=1,
            name='test-web',
            image='nginx:alpine',
            ctx=mock_ctx,
            start_after_create=True,
            env=['FOO=BAR'],
            ports={'80/tcp': [{'HostPort': '8080'}]},
            volumes=['/data:/data'],
            restart_policy='unless-stopped',
            network_mode='bridge',
            labels={'app': 'web'}
        )
        
        assert route.called
        import json
        payload = json.loads(route.calls.last.request.content)
        assert payload['name'] == 'test-web'
        assert payload['image'] == 'nginx:alpine'
        assert payload['startAfterCreate'] is True
        assert payload['env'] == ['FOO=BAR']
        assert payload['labels'] == {'app': 'web'}
        assert payload['restartPolicy'] == 'unless-stopped'
        assert payload['ports'] == {'80/tcp': [{'HostPort': '8080'}]}
        assert payload['volumeBinds'] == ['/data:/data']
        assert payload['networkMode'] == 'bridge'
        assert result['success'] is True


@pytest.mark.asyncio
async def test_run_container_exec(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import run_container_exec
    with respx.mock:
        route = respx.post('http://dockhand.test/api/containers/123/exec/run').mock(
            return_value=Response(200, json={'stdout': 'hello\\n', 'stderr': '', 'exitCode': 0})
        )
        result = await run_container_exec(environment_id=1, container_id='123', cmd=['echo', 'hello'], ctx=mock_ctx)
        assert route.called
        assert result['stdout'] == 'hello\\n'

@pytest.mark.asyncio
async def test_upload_container_file(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import upload_container_file
    import base64
    with respx.mock:
        route = respx.post('http://dockhand.test/api/containers/123/files/upload').mock(
            return_value=Response(200, json={'success': True})
        )
        b64 = base64.b64encode(b'test').decode()
        result = await upload_container_file(
            environment_id=1, 
            container_id='123', 
            directory='/app', 
            filename='test.txt',
            base64_content=b64, 
            owner='1000:1000', 
            ctx=mock_ctx
        )
        assert route.called
        assert result['success'] is True



@pytest.mark.asyncio
async def test_create_container_path(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import create_container_path
    with respx.mock:
        route = respx.post('http://dockhand.test/api/containers/123/files/create').mock(
            return_value=Response(200, json={'success': True, 'path': '/app/data', 'type': 'directory', 'owner': '1000:1000'})
        )
        result = await create_container_path(
            environment_id=1, 
            container_id='123', 
            path='/app/data', 
            type='directory',
            owner='1000:1000', 
            ctx=mock_ctx
        )
        assert route.called
        assert result['success'] is True

@pytest.mark.asyncio
async def test_chown_container_file(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import chown_container_file
    with respx.mock:
        route = respx.post('http://dockhand.test/api/containers/123/files/chown').mock(
            return_value=Response(200, json={'success': True})
        )
        result = await chown_container_file(
            environment_id=1, 
            container_id='123', 
            path='/app/data', 
            owner='1000:1000',
            recursive=True, 
            ctx=mock_ctx
        )
        assert route.called
        assert result['success'] is True


@pytest.mark.asyncio
async def test_list_containers_v1054_labels_and_health(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import list_containers
    mock_data = [
        {
            "id": "8bf78fa4451123a39f73c62a9bab2516290e9a967cf807357f1092e68d87d108",
            "name": "web-1",
            "image": "nginx:latest",
            "state": "running",
            "status": "Up 2 hours (healthy)",
            "health": "healthy",
            "labels": {
                "dockhand.tags": "prod,frontend",
                "dockhand.name": "Production Web",
            },
        }
    ]
    with respx.mock:
        route = respx.get("http://dockhand.test/api/containers?env=1").mock(
            return_value=Response(200, json=mock_data)
        )
        result = await list_containers(environment_id=1, ctx=mock_ctx)
        assert route.called
        assert result[0]["Health"] == "healthy"
        assert result[0]["Tags"] == "prod,frontend"
        assert result[0]["DisplayName"] == "Production Web"


@pytest.mark.asyncio
async def test_update_container_repull_and_start(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.containers import update_container
    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/123/update?env=1").mock(
            return_value=Response(200, json={"success": True, "id": "456", "warnings": []})
        )
        result = await update_container(
            environment_id=1,
            container_id="123",
            ctx=mock_ctx,
            image="nginx:latest",
            name="web",
            repull_image=True,
            start_after_update=True,
        )
        assert route.called
        payload = json.loads(route.calls.last.request.content)
        assert payload["repullImage"] is True
        assert payload["startAfterUpdate"] is True
        assert payload["name"] == "web"
        assert result["success"] is True


@pytest.mark.asyncio
async def test_container_compose_and_updates(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import (
        get_container_compose,
        check_container_updates,
        get_pending_container_updates,
    )
    with respx.mock:
        compose_route = respx.get("http://dockhand.test/api/containers/123/compose?env=1").mock(
            return_value=Response(
                200,
                json={
                    "compose": "services:\n  web:\n    image: nginx\n    environment:\n      - DB_PASSWORD=secret_db_pw\n      - APP_ENV=prod\n",
                    "composeFullEnv": "services:\n  web:\n    environment:\n      API_TOKEN: super_secret_token\n",
                    "serviceName": "web",
                },
            )
        )
        check_route = respx.post("http://dockhand.test/api/containers/check-updates?env=1").mock(
            return_value=Response(
                200,
                text='data: {"total": 2, "updatesFound": 1, "results": []}\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        pending_route = respx.get("http://dockhand.test/api/containers/pending-updates?env=1").mock(
            return_value=Response(
                200,
                json={
                    "environmentId": 1,
                    "minimumReleaseAgeHours": 24,
                    "pendingUpdates": [
                        {"containerId": "123", "hasImageUpdate": False, "pinnedToDigest": True}
                    ],
                },
            )
        )

        comp = await get_container_compose(environment_id=1, container_id="123", ctx=mock_ctx)
        assert compose_route.called
        assert comp["serviceName"] == "web"
        assert "DB_PASSWORD=***REDACTED***" in comp["compose"]
        assert "APP_ENV=prod" in comp["compose"]
        assert "secret_db_pw" not in comp["compose"]
        assert "API_TOKEN: ***REDACTED***" in comp["composeFullEnv"]
        assert "super_secret_token" not in comp["composeFullEnv"]

        chk = await check_container_updates(environment_id=1, ctx=mock_ctx)
        assert check_route.called
        assert chk["success"] is True

        pend = await get_pending_container_updates(environment_id=1, ctx=mock_ctx)
        assert pending_route.called
        assert pend["minimumReleaseAgeHours"] == 24
        assert pend["pendingUpdates"][0]["pinnedToDigest"] is True


@pytest.mark.asyncio
async def test_run_container_exec_truncates_output(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import run_container_exec
    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/123/exec/run?envId=1").mock(
            return_value=Response(
                200,
                json={"stdout": "A" * 500, "stderr": "B" * 500, "exitCode": 0},
            )
        )
        res = await run_container_exec(
            environment_id=1,
            container_id="123",
            cmd=["ls"],
            ctx=mock_ctx,
            max_bytes=100,
        )
        assert route.called
        assert res["truncated"] is True
        assert res["stdout"].startswith("A" * 100)
        assert "[TRUNCATED AT 100 BYTES]" in res["stdout"]
        assert res["stderr"].startswith("B" * 100)
        assert "[TRUNCATED AT 100 BYTES]" in res["stderr"]


@pytest.mark.asyncio
async def test_container_inspect_logs_stats_top_files_and_lifecycle(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import (
        get_container,
        inspect_container,
        get_container_logs,
        get_container_stats,
        get_container_top,
        list_container_files,
        get_container_file_content,
        rename_container_file,
        stop_container,
        restart_container,
        pause_container,
        unpause_container,
        delete_container,
        rename_container,
        exec_container,
    )
    inspect_payload = {
        "Id": "abcdef1234567890",
        "Image": "sha256:999888777666555",
        "Config": {
            "Env": ["APP_ENV=prod", "DB_PASSWORD=super_secret_db_pw"],
            "Labels": {"com.docker.compose.project": "myproj", "custom": "kept"},
        },
    }
    with respx.mock:
        respx.get("http://dockhand.test/api/containers/c1?env=1").mock(
            return_value=Response(200, json=inspect_payload)
        )
        respx.get("http://dockhand.test/api/containers/c1/inspect?env=1").mock(
            return_value=Response(200, json=inspect_payload)
        )
        logs_route = respx.get("http://dockhand.test/api/containers/c1/logs?env=1&tail=500").mock(
            return_value=Response(200, text="line1\nline2", headers={"Content-Type": "text/plain"})
        )
        respx.get("http://dockhand.test/api/containers/c1/stats?env=1").mock(
            return_value=Response(200, json={"cpuPercent": 12.5})
        )
        respx.get("http://dockhand.test/api/containers/c1/top?env=1").mock(
            return_value=Response(200, json={"Processes": [["root", "1", "nginx"]]})
        )
        respx.get("http://dockhand.test/api/containers/c1/files?env=1&path=%2Fetc").mock(
            return_value=Response(200, json=[{"name": "nginx.conf"}])
        )
        respx.get("http://dockhand.test/api/containers/c1/files/content?env=1&path=%2Fetc%2Fbig.txt").mock(
            return_value=Response(200, text="Z" * 500, headers={"Content-Type": "text/plain"})
        )
        respx.post("http://dockhand.test/api/containers/c1/files/rename?env=1").mock(
            return_value=Response(200, json={"renamed": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/stop?env=1").mock(
            return_value=Response(200, json={"stopped": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/restart?env=1").mock(
            return_value=Response(200, json={"restarted": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/pause?env=1").mock(
            return_value=Response(200, json={"paused": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/unpause?env=1").mock(
            return_value=Response(200, json={"unpaused": True})
        )
        respx.delete("http://dockhand.test/api/containers/c1?env=1&force=true").mock(
            return_value=Response(200, json={"deleted": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/rename?env=1").mock(
            return_value=Response(200, json={"renamed": True})
        )
        respx.post("http://dockhand.test/api/containers/c1/exec?envId=1").mock(
            return_value=Response(200, json={"execId": "ex1"})
        )

        c_get = await get_container(1, "c1", mock_ctx)
        assert c_get["Id"] == "abcdef123456"
        assert "DB_PASSWORD=***REDACTED***" in c_get["Config"]["Env"]
        assert "super_secret_db_pw" not in str(c_get)

        c_insp = await inspect_container(1, "c1", mock_ctx)
        assert c_insp["Config"]["Labels"] == {"custom": "kept"}

        # Tail > 500 should be capped to 500
        logs = await get_container_logs(1, "c1", mock_ctx, tail=9999)
        assert logs_route.called
        assert "line1" in logs

        stats = await get_container_stats(1, "c1", mock_ctx)
        assert stats["cpuPercent"] == 12.5

        top = await get_container_top(1, "c1", mock_ctx)
        assert top["Processes"][0][2] == "nginx"

        files = await list_container_files(1, "c1", mock_ctx, path="/etc")
        assert files[0]["name"] == "nginx.conf"

        content = await get_container_file_content(1, "c1", "/etc/big.txt", mock_ctx, max_bytes=100)
        assert content.startswith("Z" * 100)
        assert "[...truncated at 100 bytes" in content

        assert (await rename_container_file(1, "c1", "/a", "/b", mock_ctx))["renamed"] is True
        assert (await stop_container(1, "c1", mock_ctx))["stopped"] is True
        assert (await restart_container(1, "c1", mock_ctx))["restarted"] is True
        assert (await pause_container(1, "c1", mock_ctx))["paused"] is True
        assert (await unpause_container(1, "c1", mock_ctx))["unpaused"] is True
        assert (await delete_container(1, "c1", mock_ctx, force=True))["deleted"] is True
        assert (await rename_container(1, "c1", "c2", mock_ctx))["renamed"] is True
        assert (await exec_container(1, "c1", mock_ctx, shell="sh", user="root"))["execId"] == "ex1"

@pytest.mark.asyncio
async def test_container_scheduled_actions(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import (
        get_container_scheduled_actions,
        set_container_scheduled_actions,
    )
    import json

    with respx.mock:
        get_route = respx.get("http://dockhand.test/api/scheduled-actions/web-app?env=1").mock(
            return_value=Response(
                200,
                json={
                    "startAt": "07:00",
                    "stopAt": "23:00",
                    "enabled": True,
                    "source": "ui",
                    "labelErrors": [],
                    "systemContainer": False,
                    "lastStarted": None,
                    "lastStopped": None,
                },
            )
        )
        put_route = respx.put("http://dockhand.test/api/scheduled-actions/web-app?env=1").mock(
            return_value=Response(
                200,
                json={
                    "startAt": "08:00",
                    "stopAt": "20:00",
                    "enabled": True,
                    "source": "ui",
                    "labelErrors": [],
                    "systemContainer": False,
                    "lastStarted": None,
                    "lastStopped": None,
                },
            )
        )

        schedule = await get_container_scheduled_actions(1, "web-app", mock_ctx)
        assert get_route.called
        assert schedule["startAt"] == "07:00"
        assert schedule["stopAt"] == "23:00"
        assert schedule["enabled"] is True

        updated = await set_container_scheduled_actions(
            1, "web-app", mock_ctx, start_at="08:00", stop_at="20:00", enabled=True
        )
        assert put_route.called
        payload = json.loads(put_route.calls.last.request.content)
        assert payload["startAt"] == "08:00"
        assert payload["stopAt"] == "20:00"
        assert payload["enabled"] is True
        assert updated["startAt"] == "08:00"

        # Test clear schedule without enabled flag
        respx.put("http://dockhand.test/api/scheduled-actions/db-app?env=1").mock(
            return_value=Response(
                200,
                json={
                    "startAt": None,
                    "stopAt": None,
                    "enabled": True,
                    "source": "ui",
                    "labelErrors": [],
                    "systemContainer": False,
                    "lastStarted": None,
                    "lastStopped": None,
                },
            )
        )
        cleared = await set_container_scheduled_actions(1, "db-app", mock_ctx, start_at=None, stop_at=None)
        assert cleared["startAt"] is None


@pytest.mark.asyncio
async def test_run_container_exec_string_and_list(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.containers import run_container_exec

    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/c1/exec/run?envId=1").mock(
            return_value=Response(200, json={"stdout": "ok", "stderr": "", "exitCode": 0})
        )

        # Test string cmd -> wraps with /bin/sh -c
        res_str = await run_container_exec(
            environment_id=1,
            container_id="c1",
            cmd="ps aux | grep nginx",
            ctx=mock_ctx,
        )
        assert route.called
        sent_body = json.loads(route.calls.last.request.content)
        assert sent_body["cmd"] == ["/bin/sh", "-c", "ps aux | grep nginx"]
        assert res_str["stdout"] == "ok"

        # Test list cmd -> sent as-is
        res_list = await run_container_exec(
            environment_id=1,
            container_id="c1",
            cmd=["python3", "app.py"],
            ctx=mock_ctx,
        )
        sent_body = json.loads(route.calls.last.request.content)
        assert sent_body["cmd"] == ["python3", "app.py"]

        # Test invalid cmd type
        with pytest.raises(ValueError, match="cmd must be a string or a list of strings"):
            await run_container_exec(
                environment_id=1,
                container_id="c1",
                cmd=123,
                ctx=mock_ctx,
            )


@pytest.mark.asyncio
async def test_get_container_logs_timestamps_and_since(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.containers import get_container_logs

    with respx.mock:
        # Test logs returning JSON dict {"logs": "..."}
        route = respx.get(respx.patterns.M("http://dockhand.test/api/containers/c1/logs")).mock(
            return_value=Response(200, json={"logs": "2026-10-31T00:00:00Z line1\nline2\n"})
        )

        logs_with_ts = await get_container_logs(
            environment_id=1,
            container_id="c1",
            ctx=mock_ctx,
            timestamps=True,
            since="1h",
        )
        assert route.called
        req_params = dict(route.calls.last.request.url.params)
        assert "timestamps" not in req_params
        assert req_params["since"].isdigit()
        assert int(req_params["since"]) > 0
        assert isinstance(logs_with_ts, str)
        assert "2026-10-31T00:00:00Z line1" in logs_with_ts

        # timestamps=False strips leading RFC3339 timestamps
        logs_no_ts = await get_container_logs(
            environment_id=1,
            container_id="c1",
            ctx=mock_ctx,
            timestamps=False,
        )
        assert "2026-10-31T00:00:00Z" not in logs_no_ts
        assert logs_no_ts == "line1\nline2\n"
@pytest.mark.asyncio
async def test_list_containers_wildcard_search(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import list_containers

    containers_payload = [
        {"id": "c111222333444", "Names": ["/prod-plex"], "Image": "plex:latest", "State": "running", "Status": "Up 2 days"},
        {"id": "c222333444555", "Names": ["/prod-radarr"], "Image": "radarr:latest", "State": "running", "Status": "Up 3 days"},
        {"id": "c333444555666", "Names": ["/dev-redis"], "Image": "redis:alpine", "State": "exited", "Status": "Exited (0)"},
    ]

    with respx.mock:
        respx.get("http://dockhand.test/api/containers?env=1").mock(
            return_value=Response(200, json=containers_payload)
        )

        all_c = await list_containers(environment_id=1, ctx=mock_ctx)
        assert len(all_c) == 3

        # Wildcard match on container name
        prod_c = await list_containers(environment_id=1, ctx=mock_ctx, search="prod-*")
        assert len(prod_c) == 2
        assert [c["Name"] for c in prod_c] == ["/prod-plex", "/prod-radarr"]

        # Wildcard match with ?
        redis_c = await list_containers(environment_id=1, ctx=mock_ctx, search="*redi?")
        assert len(redis_c) == 1
        assert redis_c[0]["Name"] == "/dev-redis"


@pytest.mark.asyncio
async def test_get_pending_container_updates_release_notes_and_compact(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import get_pending_container_updates

    huge_notes = "Bug fix release notes: " + ("x" * 5000)
    updates_payload = {
        "updates": [
            {
                "containerId": "c1",
                "containerName": "plex",
                "coolingDown": True,
                "currentVersion": "1.0.0",
                "newVersion": "1.1.0",
                "releaseNotes": huge_notes,
            },
            {
                "containerId": "c2",
                "containerName": "nginx",
                "coolingDown": False,
                "currentVersion": "1.20",
                "newVersion": "1.21",
                "releaseNotes": "Small patch release",
            },
        ]
    }

    with respx.mock:
        respx.get("http://dockhand.test/api/containers/pending-updates?env=1").mock(
            return_value=Response(200, json=updates_payload)
        )

        # 1. Default: release notes truncated to 2048 bytes
        res_default = await get_pending_container_updates(environment_id=1, ctx=mock_ctx)
        c1 = res_default["updates"][0]
        assert c1["releaseNotesTruncated"] is True
        assert len(c1["releaseNotes"]) <= 2100
        assert "[TRUNCATED AT 2048 BYTES]" in c1["releaseNotes"]
        assert res_default["updates"][1]["releaseNotes"] == "Small patch release"

        # 2. Compact mode: release notes completely omitted to save tokens
        res_compact = await get_pending_container_updates(environment_id=1, ctx=mock_ctx, compact=True)
        assert "releaseNotes" not in res_compact["updates"][0]
        assert "releaseNotes" not in res_compact["updates"][1]
        assert res_compact["updates"][0]["containerName"] == "plex"
        assert res_compact["updates"][0]["coolingDown"] is True

        # 3. include_release_notes=False
        res_no_notes = await get_pending_container_updates(environment_id=1, ctx=mock_ctx, include_release_notes=False)
        assert "releaseNotes" not in res_no_notes["updates"][0]
@pytest.mark.asyncio
async def test_container_files_with_special_characters(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import get_container_file_content, write_container_file_content, delete_container_file

    with respx.mock:
        # File with curly braces and equals sign like config{v1}=prod.conf
        content_route = respx.get(
            respx.patterns.M("http://dockhand.test/api/containers/c1/files/content")
        ).mock(
            return_value=Response(200, text="config_content=123", headers={"Content-Type": "text/plain"})
        )
        write_route = respx.put(
            respx.patterns.M("http://dockhand.test/api/containers/c1/files/content")
        ).mock(
            return_value=Response(200, json={"success": True})
        )
        delete_route = respx.delete(
            respx.patterns.M("http://dockhand.test/api/containers/c1/files/delete")
        ).mock(
            return_value=Response(200, json={"success": True})
        )

        file_path = "/etc/app/config{v1}=prod.conf"
        content = await get_container_file_content(1, "c1", file_path, mock_ctx)
        assert content_route.called
        assert content == "config_content=123"

        res_write = await write_container_file_content(1, "c1", file_path, "new_content=456", mock_ctx)
        assert write_route.called
        assert res_write["success"] is True

        res_delete = await delete_container_file(1, "c1", file_path, mock_ctx)
        assert delete_route.called
        assert res_delete["success"] is True


@pytest.mark.asyncio
async def test_list_containers_pagination(mock_client, mock_ctx):
    from dockhand_mcp.tools.containers import list_containers

    payload = [
        {"id": f"c{i:012d}", "Names": [f"/svc-{i}"], "Image": "nginx:alpine", "State": "running", "Status": "Up"}
        for i in reversed(range(5))
    ]
    with respx.mock:
        respx.get("http://dockhand.test/api/containers?env=1").mock(
            return_value=Response(200, json=payload)
        )
        page = await list_containers(environment_id=1, ctx=mock_ctx, search="svc-*", limit=2, offset=1)
        assert page["total"] == 5
        assert page["limit"] == 2
        assert page["offset"] == 1
        assert page["hasMore"] is True
        assert [c["Name"] for c in page["items"]] == ["/svc-1", "/svc-2"]


@pytest.mark.asyncio
async def test_update_container_runtime(mock_client, mock_ctx):
    import json
    from mcp.server.fastmcp import FastMCP
    from dockhand_mcp.tools.containers import update_container_runtime
    from dockhand_mcp.tools import get_tool_annotations, register_all_tools

    ann = get_tool_annotations("update_container_runtime")
    assert ann.readOnlyHint is False
    assert ann.destructiveHint is True

    # Verify FastMCP schema does not expose required *args and excludes tool in read-only mode
    mcp = FastMCP("test-runtime")
    register_all_tools(mcp, read_only=False)
    rt_tool = mcp._tool_manager.get_tool("update_container_runtime")
    assert rt_tool is not None
    assert "args" not in rt_tool.parameters.get("properties", {})
    assert rt_tool.parameters.get("required") == ["container_id"]

    mcp_ro = FastMCP("test-runtime-ro")
    register_all_tools(mcp_ro, read_only=True)
    assert mcp_ro._tool_manager.get_tool("update_container_runtime") is None

    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/c1/update-runtime?env=1").mock(
            return_value=Response(200, json={"success": True, "warnings": ["Memory swap warning"]})
        )

        # Case 1: NanoCpus + memory + restart policy + pids/blkio
        res = await update_container_runtime(
            container_id="c1",
            ctx=mock_ctx,
            environment_id=1,
            cpus=1.5,
            memory="512m",
            memory_reservation="256m",
            memory_swap="-1",
            restart_policy="on-failure",
            restart_max_retries=5,
            pids_limit=256,
            cpu_shares=512,
            cpuset_cpus="0-1",
            cpuset_mems="0",
            blkio_weight=500,
        )
        assert route.called
        sent = json.loads(route.calls.last.request.content)
        assert sent == {
            "NanoCpus": 1_500_000_000,
            "Memory": 512 * 1024**2,
            "MemoryReservation": 256 * 1024**2,
            "MemorySwap": -1,
            "RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 5},
            "CpuShares": 512,
            "CpusetCpus": "0-1",
            "CpusetMems": "0",
            "PidsLimit": 256,
            "BlkioWeight": 500,
        }
        assert res == {"success": True, "warnings": ["Memory swap warning"]}

        # Case 2: CFS period + quota (without cpus)
        res_cfs = await update_container_runtime(
            container_id="c1",
            ctx=mock_ctx,
            environment_id=1,
            cpu_period=100000,
            cpu_quota=50000,
        )
        assert json.loads(route.calls.last.request.content) == {
            "CpuPeriod": 100000,
            "CpuQuota": 50000,
        }
        assert res_cfs["success"] is True

        # Case 3: Call through registered FastMCP tool path
        tool_result = await rt_tool.fn(container_id="c1", memory="512m", environment_id=1, ctx=mock_ctx)
        assert tool_result["success"] is True

    # Validation checks
    with pytest.raises(ValueError, match="At least one runtime update field"):
        await update_container_runtime(container_id="c1", ctx=mock_ctx, environment_id=1)

    with pytest.raises(ValueError, match="Cannot combine 'cpus'"):
        await update_container_runtime(
            container_id="c1", ctx=mock_ctx, environment_id=1, cpus=1.0, cpu_period=100000
        )

    with pytest.raises(ValueError, match="Cannot combine 'cpus'"):
        await update_container_runtime(
            container_id="c1", ctx=mock_ctx, environment_id=1, cpus=1.0, cpu_quota=50000
        )

    with pytest.raises(ValueError, match="requires restart_policy='on-failure'"):
        await update_container_runtime(
            container_id="c1", ctx=mock_ctx, environment_id=1, restart_max_retries=2, pids_limit=256
        )

    with pytest.raises(ValueError, match="Invalid restart_policy"):
        await update_container_runtime(container_id="c1", ctx=mock_ctx, environment_id=1, restart_policy="invalid")

    for bad_cpus in (0, -0.5):
        with pytest.raises(ValueError, match="Invalid 'cpus'"):
            await update_container_runtime(container_id="c1", ctx=mock_ctx, environment_id=1, cpus=bad_cpus)

    with pytest.raises(ValueError, match="Invalid memory value"):
        await update_container_runtime(container_id="c1", ctx=mock_ctx, environment_id=1, memory="0")

    with pytest.raises(ValueError, match="Invalid 'CpuQuota'"):
        await update_container_runtime(container_id="c1", ctx=mock_ctx, environment_id=1, cpu_quota=0)

    with pytest.raises(ValueError, match="Invalid restart_max_retries"):
        await update_container_runtime(
            container_id="c1", ctx=mock_ctx, environment_id=1, restart_policy="on-failure", restart_max_retries=-1
        )


@pytest.mark.asyncio
async def test_containers_remaining_edge_branches(mock_client, mock_ctx):
    import base64
    from dockhand_mcp.tools.containers import (
        update_container_runtime,
        upload_container_file,
        run_container_exec,
        check_container_updates,
        get_pending_container_updates,
    )

    # 1. upload_container_file > 10 MiB raises ValueError
    oversized = base64.b64encode(b"a" * (10 * 1024 * 1024 + 1)).decode("ascii")
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        await upload_container_file(1, "c1", "/tmp", "big.bin", oversized, mock_ctx)

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "default", "isDefault": True}])
        )
        # 2. update_container_runtime legacy positional (env_id, container_id, ctx)
        respx.post("http://dockhand.test/api/containers/c1/update-runtime?env=1").mock(
            return_value=Response(200, json={"success": True})
        )
        rt = await update_container_runtime(1, "c1", mock_ctx, cpus=1.0)  # type: ignore[arg-type]
        assert rt["success"] is True

        # 3. run_container_exec legacy positional (env_id, container_id, cmd, ctx)
        respx.post("http://dockhand.test/api/containers/c1/exec/run?envId=1").mock(
            return_value=Response(200, json={"stdout": "hi", "exitCode": 0})
        )
        ex = await run_container_exec(1, "c1", "echo hi", mock_ctx)  # type: ignore[arg-type]
        assert ex["stdout"] == "hi"

        # 4. check_container_updates(ctx) positional ctx
        respx.post("http://dockhand.test/api/containers/check-updates?env=1").mock(
            return_value=Response(
                200,
                text='data: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        chk = await check_container_updates(mock_ctx)
        assert chk["success"] is True

        # 5. get_pending_container_updates with non-dict item, nested dict value, and top-level list
        respx.get("http://dockhand.test/api/containers/pending-updates?env=1").mock(
            side_effect=[
                Response(
                    200,
                    json={
                        "updates": ["raw-str-item"],
                        "featured": {"containerName": "web", "releaseNotes": "verbose"},
                    },
                ),
                Response(
                    200,
                    json=[{"containerName": "db", "releaseNotes": "long notes"}],
                ),
            ]
        )
        res_dict = await get_pending_container_updates(environment_id=1, ctx=mock_ctx, compact=True)
        assert res_dict["updates"] == ["raw-str-item"]
        assert "releaseNotes" not in res_dict["featured"]

        res_list = await get_pending_container_updates(environment_id=1, ctx=mock_ctx, compact=True)
        assert "releaseNotes" not in res_list[0]


@pytest.mark.asyncio
async def test_update_container_static_ips_v1_0_62(mock_client, mock_ctx):
    import json
    from dockhand_mcp.tools.containers import update_container

    with respx.mock:
        route = respx.post("http://dockhand.test/api/containers/c1/update?env=1").mock(
            return_value=Response(200, json={"success": True, "id": "c1-new"})
        )

        res = await update_container(
            environment_id=1,
            container_id="c1",
            ctx=mock_ctx,
            network_ipv4_address=" 172.20.0.10 ",
            network_ipv6_address=" fd00::10 ",
        )
        assert res["success"] is True
        body = json.loads(route.calls.last.request.content)
        assert body["networkIpv4Address"] == "172.20.0.10"
        assert body["networkIpv6Address"] == "fd00::10"

        # Empty strings clear static IPs via null
        await update_container(
            environment_id=1,
            container_id="c1",
            ctx=mock_ctx,
            network_ipv4_address="",
            network_ipv6_address="  ",
        )
        cleared = json.loads(route.calls.last.request.content)
        assert cleared["networkIpv4Address"] is None
        assert cleared["networkIpv6Address"] is None

