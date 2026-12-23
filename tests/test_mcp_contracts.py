"""
FastMCP schema, signature, and end-to-end tool dispatch contract tests.

Ensures every registered MCP tool can be validated and invoked through FastMCP's
Pydantic arg_model and tool_manager.call_tool() without phantom *args/**kwargs
or leaked Context parameters.
"""

import inspect
from typing import Any
from unittest.mock import MagicMock

import pytest
import respx
from httpx import Response
from mcp.server.fastmcp import FastMCP

from dockhand_mcp.tools import register_all_tools


def _dummy_value_for_schema(prop_schema: dict[str, Any]) -> Any:
    """Return a minimal valid dummy value for a JSON Schema property."""
    if "anyOf" in prop_schema:
        for branch in prop_schema["anyOf"]:
            if branch.get("type") != "null":
                return _dummy_value_for_schema(branch)
        return None
    t = prop_schema.get("type")
    if t == "string":
        return "test-value"
    if t == "integer":
        return 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        return {}
    return "test-value"


class TestMCPToolSchemaContracts:
    """Contract tests across all registered FastMCP tools."""

    def test_all_tool_signatures_and_schemas_are_valid(self):
        mcp = FastMCP("contract-check")
        register_all_tools(mcp, read_only=False, disabled_tools=frozenset())
        tools = mcp._tool_manager._tools
        assert len(tools) == 296

        for name, tool in tools.items():
            # 1. No variadic *args or **kwargs in Python signature
            sig = inspect.signature(tool.fn)
            for param_name, param in sig.parameters.items():
                assert param.kind not in (
                    inspect.Parameter.VAR_POSITIONAL,
                    inspect.Parameter.VAR_KEYWORD,
                ), f"Tool {name!r} has variadic parameter {param_name!r} ({param.kind.name})"

            # 2. No phantom args/kwargs or leaked ctx in generated JSON Schema
            props = tool.parameters.get("properties", {})
            req = tool.parameters.get("required", [])
            for forbidden in ("args", "kwargs", "ctx"):
                assert forbidden not in props, f"Tool {name!r} exposes {forbidden!r} in properties"
                assert forbidden not in req, f"Tool {name!r} requires {forbidden!r} in schema"

            # 3. Non-empty description and valid ToolAnnotations
            assert isinstance(tool.description, str) and tool.description.strip(), (
                f"Tool {name!r} is missing a description"
            )
            assert tool.annotations is not None, f"Tool {name!r} is missing ToolAnnotations"

            # 4. Pydantic arg_model validates minimal required arguments
            minimal_args = {
                req_key: _dummy_value_for_schema(props[req_key])
                for req_key in req
            }
            validated = tool.fn_metadata.arg_model.model_validate(minimal_args)
            assert validated is not None


class TestMCPToolDispatchEndToEnd:
    """End-to-end dispatch tests through FastMCP's tool_manager.call_tool()."""

    @pytest.mark.asyncio
    async def test_dispatch_representative_tools_through_fastmcp(self, mock_client):
        mcp = FastMCP("dispatch-check")
        register_all_tools(mcp, read_only=False, disabled_tools=frozenset())

        mock_ctx = MagicMock()
        mock_ctx.request_context.lifespan_context = {"dockhand": mock_client}

        with respx.mock:
            respx.get("http://dockhand.test/api/health").mock(
                return_value=Response(200, json={"status": "ok"})
            )
            respx.get("http://dockhand.test/api/containers?env=1").mock(
                return_value=Response(
                    200,
                    json=[{"id": "c1", "Names": ["/web"], "Image": "nginx", "State": "running", "Status": "Up"}],
                )
            )
            respx.get(respx.patterns.M("http://dockhand.test/api/containers/c1/logs")).mock(
                return_value=Response(200, json={"logs": "hello\n"})
            )
            respx.post("http://dockhand.test/api/containers/c1/update-runtime?env=1").mock(
                return_value=Response(200, json={"success": True, "warnings": []})
            )
            respx.get("http://dockhand.test/api/stacks?env=1").mock(
                return_value=Response(
                    200,
                    json=[{"id": 1, "name": "app", "status": "running", "environmentId": 1}],
                )
            )
            respx.get("http://dockhand.test/api/git/stacks").mock(
                return_value=Response(
                    200,
                    json=[{"id": 33, "stackName": "radarr", "syncStatus": "synced"}],
                )
            )
            respx.post("http://dockhand.test/api/git/stacks/33/sync").mock(
                return_value=Response(200, json={"success": True, "commit": "abc", "updated": False})
            )
            respx.post("http://dockhand.test/api/git/stacks/33/deploy-stream").mock(
                return_value=Response(
                    200,
                    text='data: {"success": true}\n\n',
                    headers={"Content-Type": "text/event-stream"},
                )
            )
            respx.get("http://dockhand.test/api/images?env=1").mock(
                return_value=Response(200, json=[{"Id": "sha256:1234567890ab", "RepoTags": ["nginx:latest"]}])
            )
            respx.get("http://dockhand.test/api/networks?env=1").mock(
                return_value=Response(200, json=[{"Id": "n1", "Name": "bridge", "Driver": "bridge", "Scope": "local"}])
            )
            respx.get("http://dockhand.test/api/volumes?env=1").mock(
                return_value=Response(200, json={"Volumes": [{"Name": "v1", "Driver": "local", "Mountpoint": "/v1"}]})
            )
            respx.put("http://dockhand.test/api/preferences/language").mock(
                return_value=Response(200, json={"language": "ko"})
            )

            health = await mcp._tool_manager.call_tool("health_check", {}, context=mock_ctx)
            assert health == {"status": "ok"}

            containers = await mcp._tool_manager.call_tool(
                "list_containers", {"environment_id": 1, "limit": 10, "offset": 0}, context=mock_ctx
            )
            assert containers["total"] == 1

            logs = await mcp._tool_manager.call_tool(
                "get_container_logs", {"container_id": "c1", "environment_id": 1, "tail": 5}, context=mock_ctx
            )
            assert logs == "hello\n"

            rt = await mcp._tool_manager.call_tool(
                "update_container_runtime", {"container_id": "c1", "environment_id": 1, "memory": "256m"}, context=mock_ctx
            )
            assert rt["success"] is True

            stacks = await mcp._tool_manager.call_tool(
                "list_stacks", {"environment_id": 1, "limit": 5, "offset": 0}, context=mock_ctx
            )
            assert stacks["total"] == 1

            git_sync = await mcp._tool_manager.call_tool(
                "sync_and_deploy_git_stack", {"stack_id": "radarr"}, context=mock_ctx
            )
            assert git_sync["sync"]["success"] is True
            assert git_sync["deploy"]["success"] is True

            imgs = await mcp._tool_manager.call_tool(
                "list_images", {"environment_id": 1, "limit": 5}, context=mock_ctx
            )
            assert imgs["total"] == 1

            nets = await mcp._tool_manager.call_tool(
                "list_networks", {"environment_id": 1, "limit": 5}, context=mock_ctx
            )
            assert nets["total"] == 1

            vols = await mcp._tool_manager.call_tool(
                "list_volumes", {"environment_id": 1, "limit": 5}, context=mock_ctx
            )
            assert vols["total"] == 1

            lang = await mcp._tool_manager.call_tool(
                "set_language_preference", {"language": "ko"}, context=mock_ctx
            )
            assert lang == {"language": "ko"}


class TestRegistrarAndServerEntrypoint:
    """Tests for ToolRegistrar decorator/delegation and server.py helpers."""

    def test_tool_registrar_decorator_and_getattr(self):
        from dockhand_mcp.tools import _AnnotatedToolRegistrar

        mcp = FastMCP("registrar-check")
        registrar = _AnnotatedToolRegistrar(mcp, read_only=False, disabled_tools=frozenset())

        @registrar.tool(name="custom_ping")
        async def ping() -> str:
            """Ping tool."""
            return "pong"

        assert "custom_ping" in mcp._tool_manager._tools
        assert registrar.name == "registrar-check"

    def test_server_get_client_and_main(self, monkeypatch, mock_client):
        from dockhand_mcp import server
        from dockhand_mcp.utils import get_client, redact_and_truncate, validate_non_negative_int

        mock_ctx = MagicMock()
        mock_ctx.request_context.lifespan_context = {"dockhand": mock_client}
        assert get_client(mock_ctx) is mock_client
        assert validate_non_negative_int(0, "offset") == 0
        clipped, was_trunc = redact_and_truncate("DB_PASSWORD=secret\nok", 64)
        assert "secret" not in clipped and was_trunc is False

        called = []
        monkeypatch.setattr(server.mcp, "run", lambda: called.append(True))
        server.main()
        assert called == [True]


class TestMCPClientSessionEndToEnd:
    """In-memory MCP ClientSession protocol tests (initialize -> list_tools -> call_tool)."""

    @pytest.mark.asyncio
    async def test_client_session_protocol_errors_204_concurrency_and_env_filtering(
        self, monkeypatch
    ):
        import asyncio
        import json
        from contextlib import asynccontextmanager
        from mcp.shared.memory import create_connected_server_and_client_session
        from dockhand_mcp.client import DockhandClient

        # 1. Verify DOCKHAND_DISABLE_TOOLS & DOCKHAND_READ_ONLY parsed from real os.environ
        monkeypatch.setenv("DOCKHAND_READ_ONLY", "true")
        monkeypatch.setenv("DOCKHAND_DISABLE_TOOLS", " health_check , , get_host_info ")
        ro_mcp = FastMCP("env-filter-check")
        register_all_tools(ro_mcp)
        ro_names = set(ro_mcp._tool_manager._tools.keys())
        assert "health_check" not in ro_names
        assert "get_host_info" not in ro_names
        assert "delete_container" not in ro_names
        assert "list_containers" in ro_names
        monkeypatch.delenv("DOCKHAND_READ_ONLY", raising=False)
        monkeypatch.delenv("DOCKHAND_DISABLE_TOOLS", raising=False)

        # 2. Wire a real FastMCP server with lifespan -> ClientSession
        with respx.mock(base_url="http://dockhand.test", assert_all_called=False) as router:
            async def _slow_envs(_request):
                await asyncio.sleep(0.02)
                return Response(200, json=[{"id": 1, "name": "default", "isDefault": True}])

            env_route = router.get("/api/environments").mock(side_effect=_slow_envs)
            router.get("/api/containers").respond(
                200,
                json=[{"id": "c1", "Names": ["/web"], "Image": "nginx", "State": "running", "Status": "Up"}],
            )
            router.get("/api/stacks").respond(
                200, json=[{"id": 1, "name": "app", "status": "running", "environmentId": 1}]
            )
            router.get("/api/images").respond(
                200, json=[{"Id": "sha256:1234567890ab", "RepoTags": ["nginx:latest"]}]
            )
            router.get("/api/networks").respond(
                200, json=[{"Id": "n1", "Name": "bridge", "Driver": "bridge", "Scope": "local"}]
            )
            router.get("/api/volumes").respond(
                200, json={"Volumes": [{"Name": "v1", "Driver": "local", "Mountpoint": "/v1"}]}
            )
            router.get("/api/containers/c1/logs").respond(204)
            router.get("/api/containers/c1/files/content").respond(204)
            router.get("/api/changelog").respond(204)
            router.post("/api/containers/c1/start").respond(204)
            router.get("/api/health").respond(500, text="server exploded")

            @asynccontextmanager
            async def _test_lifespan(_srv: FastMCP):
                async with DockhandClient("http://dockhand.test", api_token="tok_test") as c:
                    yield {"dockhand": c}

            srv = FastMCP("session-e2e", lifespan=_test_lifespan)
            register_all_tools(srv, read_only=False, disabled_tools=frozenset())

            async with create_connected_server_and_client_session(srv) as session:
                await session.initialize()

                # Cold-start concurrent env-optional calls must resolve /api/environments only ONCE
                results = await asyncio.gather(
                    session.call_tool("list_containers", {}),
                    session.call_tool("list_stacks", {}),
                    session.call_tool("list_images", {}),
                    session.call_tool("list_networks", {}),
                    session.call_tool("list_volumes", {}),
                )
                assert all(r.isError is False for r in results)
                assert env_route.call_count == 1

                # 204 No Content on -> str tools returns "" cleanly (no Pydantic outputSchema crash)
                logs_res = await session.call_tool("get_container_logs", {"container_id": "c1"})
                assert logs_res.isError is False
                assert logs_res.content[0].text == ""

                file_res = await session.call_tool(
                    "get_container_file_content", {"container_id": "c1", "path": "/empty"}
                )
                assert file_res.isError is False
                assert file_res.content[0].text == ""

                cl_res = await session.call_tool("get_changelog", {})
                assert cl_res.isError is False
                assert cl_res.content[0].text == ""

                # 204 No Content on -> dict tool succeeds
                start_res = await session.call_tool("start_container", {"container_id": "c1"})
                assert start_res.isError is False

                # HTTP 500 surfaces as isError=True
                err_res = await session.call_tool("health_check", {})
                assert err_res.isError is True
                assert "500" in err_res.content[0].text

                # Invalid argument validation surfaces as isError=True
                val_res = await session.call_tool("get_vulnerability_count", {"group_by": "invalid"})
                assert val_res.isError is True
                assert "Invalid group_by" in val_res.content[0].text

                # Verify serialized token-budget truncation on huge exec output
                router.post("/api/containers/c1/exec/run").respond(
                    200, json={"stdout": "A" * 50000, "stderr": "", "exitCode": 0}
                )
                exec_res = await session.call_tool(
                    "run_container_exec",
                    {"container_id": "c1", "cmd": "cat big", "max_bytes": 512},
                )
                assert exec_res.isError is False
                parsed_exec = json.loads(exec_res.content[0].text)
                assert parsed_exec["truncated"] is True
                assert len(exec_res.content[0].text) < 1024
