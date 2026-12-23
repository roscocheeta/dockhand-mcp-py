"""
Tests for DockhandClient HTTP methods, error handling, and path encoding.
"""

import pytest
import respx
import httpx
from httpx import Response

from dockhand_mcp.client import DockhandClient, DockhandAPIError
from dockhand_mcp.utils import encode_path
from tests.conftest import (
    TEST_BASE_URL,
    TEST_USERNAME,
    TEST_PASSWORD,
    LOGIN_PATH,
    SESSION_COOKIE,
    mock_login_success,
)


class TestGenericHTTPMethods:
    """Tests for get/post/put/delete methods."""

    async def test_get_returns_json(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """GET should return parsed JSON."""
        mock_router.get("/api/containers").respond(
            200, json=[{"id": "abc", "name": "nginx"}]
        )
        result = await mock_client.get("/api/containers")
        assert isinstance(result, list)
        assert result[0]["id"] == "abc"

    async def test_get_passes_query_params(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """GET should forward query parameters."""
        route = mock_router.get("/api/containers").respond(200, json=[])
        await mock_client.get("/api/containers", params={"env": 1, "all": "true"})

        request = route.calls[0].request
        assert "env=1" in str(request.url)
        assert "all=true" in str(request.url)

    async def test_get_filters_none_params(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """GET should filter out None-valued params."""
        route = mock_router.get("/api/containers").respond(200, json=[])
        await mock_client.get("/api/containers", params={"env": 1, "filter": None})

        request = route.calls[0].request
        assert "env=1" in str(request.url)
        assert "filter" not in str(request.url)

    async def test_post_sends_json_body(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """POST should send a JSON body."""
        route = mock_router.post("/api/stacks").respond(200, json={"name": "mystack"})
        await mock_client.post("/api/stacks", json={"name": "mystack", "compose": "..."})

        request = route.calls[0].request
        assert b"mystack" in request.content

    async def test_put_sends_json_body(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """PUT should send a JSON body."""
        route = mock_router.put("/api/stacks/mystack").respond(200, json={"updated": True})
        await mock_client.put("/api/stacks/mystack", json={"compose": "new"})

        request = route.calls[0].request
        assert b"new" in request.content

    async def test_delete_with_body(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """DELETE should support an optional JSON body (some Dockhand endpoints need this)."""
        route = mock_router.delete("/api/users/1/roles").respond(200, json={"ok": True})
        await mock_client.delete("/api/users/1/roles", json={"role": "viewer"})

        request = route.calls[0].request
        assert b"viewer" in request.content


class TestErrorHandling:
    """Tests for API error handling."""

    async def test_404_raises_api_error(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """A 404 response should raise DockhandAPIError."""
        mock_router.get("/api/containers/nonexistent").respond(404, text="Not found")

        with pytest.raises(DockhandAPIError) as exc_info:
            await mock_client.get("/api/containers/nonexistent")

        assert exc_info.value.status_code == 404
        assert "Not found" in exc_info.value.detail

    async def test_500_raises_api_error(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """A 500 response should raise DockhandAPIError."""
        mock_router.get("/api/health").respond(500, text="Internal server error")

        with pytest.raises(DockhandAPIError) as exc_info:
            await mock_client.get("/api/health")

        assert exc_info.value.status_code == 500

    async def test_api_error_includes_method_and_path(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """DockhandAPIError should include the HTTP method and path."""
        mock_router.delete("/api/containers/abc").respond(409, text="Conflict")

        with pytest.raises(DockhandAPIError) as exc_info:
            await mock_client.delete("/api/containers/abc")

        assert exc_info.value.method == "DELETE"
        assert "/api/containers/abc" in exc_info.value.path

    async def test_api_error_truncates_large_body_to_300_chars(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """DockhandAPIError should truncate raw error bodies to 300 characters."""
        mock_router.get("/api/error-trace").respond(500, text="X" * 1000)

        with pytest.raises(DockhandAPIError) as exc_info:
            await mock_client.get("/api/error-trace")

        assert len(exc_info.value.detail) == 300

    async def test_plain_text_response(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """Non-JSON responses should be returned as plain text."""
        mock_router.get("/api/changelog").respond(
            200, text="# Changelog\n- v1.0", headers={"Content-Type": "text/plain"}
        )
        result = await mock_client.get("/api/changelog")
        assert "Changelog" in result

    async def test_200_html_response_rejected(self, mock_client: DockhandClient, mock_router: respx.MockRouter):
        """A 200 text/html page (e.g. proxy login page) must raise DockhandAPIError."""
        mock_router.get("/api/containers").respond(
            200,
            text="<html><body>Sign in</body></html>",
            headers={"Content-Type": "text/html; charset=utf-8"},
        )
        with pytest.raises(DockhandAPIError, match="Unexpected HTML response") as exc_info:
            await mock_client.get("/api/containers")
        assert exc_info.value.status_code == 200

    async def test_3xx_redirects_raise_api_error_across_all_request_paths(
        self, mock_client: DockhandClient, mock_router: respx.MockRouter
    ):
        """3xx redirects must raise DockhandAPIError in _request_raw, _request_sse, and download_bytes."""
        mock_router.post("/api/containers/1/start").respond(
            302, headers={"Location": "https://auth.example.com/login"}
        )
        with pytest.raises(DockhandAPIError, match="Unexpected redirect") as exc_post:
            await mock_client.post("/api/containers/1/start")
        assert exc_post.value.status_code == 302
        assert "auth.example.com/login" in exc_post.value.detail

        mock_router.post("/api/stacks/web/deploy").respond(
            302, headers={"Location": "https://user:secret@auth.example.com/login"}
        )
        with pytest.raises(DockhandAPIError, match="Unexpected redirect") as exc_sse:
            await mock_client.post_sse("/api/stacks/web/deploy")
        assert exc_sse.value.status_code == 302
        assert "secret" not in exc_sse.value.detail

        mock_router.get("/api/vulnerabilities/export").respond(
            301, headers={"Location": "/login?token=relsecret"}
        )
        with pytest.raises(DockhandAPIError, match="Unexpected redirect") as exc_dl:
            await mock_client.download_bytes("/api/vulnerabilities/export")
        assert exc_dl.value.status_code == 301
        assert "relsecret" not in exc_dl.value.detail
        assert "***REDACTED***" in exc_dl.value.detail

        # Scheme-relative and Location-less redirects
        mock_router.get("/api/redirect-scheme-rel").respond(
            307, headers={"Location": "//user:pass123@auth.example.com/login?api_key=k1"}
        )
        with pytest.raises(DockhandAPIError) as exc_sr:
            await mock_client.get("/api/redirect-scheme-rel")
        assert exc_sr.value.status_code == 307
        assert "pass123" not in exc_sr.value.detail
        assert "k1" not in exc_sr.value.detail

        mock_router.get("/api/redirect-no-loc").respond(302)
        with pytest.raises(DockhandAPIError) as exc_nl:
            await mock_client.get("/api/redirect-no-loc")
        assert exc_nl.value.status_code == 302


class TestClientLifecycle:
    """Tests for client creation and cleanup."""

    async def test_close_releases_client(self, mock_router: respx.MockRouter):
        """Calling close() should release the httpx client."""
        client = DockhandClient(TEST_BASE_URL, TEST_USERNAME, TEST_PASSWORD)
        await client.close()
        # After close, the internal client should be closed.
        assert client._client.is_closed

    async def test_context_manager(self, mock_router: respx.MockRouter):
        """DockhandClient should support async context manager."""
        async with DockhandClient(TEST_BASE_URL, TEST_USERNAME, TEST_PASSWORD) as client:
            assert not client._client.is_closed
        # After exiting context, client should be closed.
        assert client._client.is_closed


class TestPathEncoding:
    """Tests for URL path encoding utility."""

    def test_encode_plain_string(self):
        assert encode_path("abc123") == "abc123"

    def test_encode_slashes(self):
        assert encode_path("my/container") == "my%2Fcontainer"

    def test_encode_spaces(self):
        assert encode_path("my container") == "my%20container"

    def test_encode_special_chars(self):
        result = encode_path("stack+name@v2")
        assert "+" not in result or "%2B" in result
        assert "@" not in result or "%40" in result


class TestSSEParsing:
    """Tests for Server-Sent Events parsing in _parse_sse_response."""

    def test_parse_sse_success_with_output(self):
        resp = httpx.Response(
            200, 
            text='data: {"output": "pulling image..."}\n\ndata: {"output": "done"}\n\ndata: {"success": true}\n',
            headers={"Content-Type": "text/event-stream"}
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is True
        assert result["output"] == "pulling image...\ndone"

    def test_parse_sse_error(self):
        resp = httpx.Response(
            200, 
            text='data: {"output": "starting..."}\n\ndata: {"error": "port 80 already in use"}\n\ndata: {"success": false}\n',
            headers={"Content-Type": "text/event-stream"}
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "port 80 already in use" in result["output"]

    def test_parse_sse_invalid_json_without_terminal_event_fails(self):
        resp = httpx.Response(
            200,
            text='data: plain text line 1\n\ndata: plain text line 2\n',
            headers={"Content-Type": "text/event-stream"}
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "plain text line 1" in result["output"]
        assert "plain text line 2" in result["output"]

    def test_parse_sse_error_event_without_success_field_fails(self):
        resp = httpx.Response(
            200,
            text='event: error\ndata: {"error": "container failed to start"}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "container failed to start" in result["output"]

    def test_parse_sse_cut_stream_without_terminal_event_fails(self):
        resp = httpx.Response(
            200,
            text='event: progress\ndata: {"output": "pulling layer 1..."}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "pulling layer 1..." in result["output"]

    def test_parse_sse_empty_stream_fails(self):
        resp = httpx.Response(
            200,
            text="",
            headers={"Content-Type": "text/event-stream"},
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert result["output"] == ""

    def test_parse_sse_html_body_fails(self):
        resp = httpx.Response(
            200,
            text="<!DOCTYPE html><html><body>Login</body></html>",
            headers={"Content-Type": "text/html; charset=utf-8"},
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "Login" in result["output"]

    def test_parse_sse_false_then_true_stays_false(self):
        resp = httpx.Response(
            200,
            text=(
                'data: {"success": false, "error": "step 1 failed"}\n\n'
                'data: {"success": true, "output": "step 2 ok"}\n\n'
            ),
            headers={"Content-Type": "text/event-stream"},
        )
        result = DockhandClient._parse_sse_response(resp)
        assert result["success"] is False
        assert "step 1 failed" in result["output"]

    def test_parse_sse_dockhand_terminal_event_shapes(self):
        # event: result with non-boolean payload (check-updates / scan-all / backup run)
        resp_result = httpx.Response(
            200,
            text='event: progress\ndata: {"checked": 1, "total": 1}\n\nevent: result\ndata: {"total": 1, "updatesFound": 0, "results": []}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        assert DockhandClient._parse_sse_response(resp_result)["success"] is True

        # event: result with cancelled=True fails
        resp_cancelled = httpx.Response(
            200,
            text='event: result\ndata: {"scanned": 1, "total": 5, "cancelled": true}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        assert DockhandClient._parse_sse_response(resp_cancelled)["success"] is False

        # batch complete event with failed=0 succeeds, failed>0 fails
        resp_batch_ok = httpx.Response(
            200,
            text='data: {"type": "complete", "summary": {"total": 2, "success": 2, "failed": 0}}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        assert DockhandClient._parse_sse_response(resp_batch_ok)["success"] is True

        resp_batch_fail = httpx.Response(
            200,
            text='data: {"type": "complete", "summary": {"total": 2, "success": 1, "failed": 1}}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        assert DockhandClient._parse_sse_response(resp_batch_fail)["success"] is False

        # non-dict JSON data payload without terminal event fails
        resp_scalar = httpx.Response(
            200,
            text='data: "just a string"\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        res_scalar = DockhandClient._parse_sse_response(resp_scalar)
        assert res_scalar["success"] is False
        assert "just a string" in res_scalar["output"]

        # multi-line data: fields within a single SSE event are joined before JSON decode
        resp_multiline = httpx.Response(
            200,
            text='event: result\ndata: {"scanned": 1,\ndata: "total": 1}\n\n',
            headers={"Content-Type": "text/event-stream"},
        )
        assert DockhandClient._parse_sse_response(resp_multiline)["success"] is True


class TestReadOnlyAndToolAnnotations:
    """Tests for DOCKHAND_READ_ONLY enforcement and MCP ToolAnnotations."""

    async def test_read_only_mode_allows_get_and_blocks_mutating_methods(self, mock_router: respx.MockRouter):
        """Read-only client should allow login + GET, but reject POST/PUT/DELETE/SSE with 403."""
        mock_login_success(mock_router)
        get_route = mock_router.get("/api/containers").respond(200, json=[{"id": "123"}])
        post_route = mock_router.post("/api/containers").respond(200, json={})

        client = DockhandClient(TEST_BASE_URL, TEST_USERNAME, TEST_PASSWORD, read_only=True)
        try:
            res = await client.get("/api/containers")
            assert res == [{"id": "123"}]
            assert get_route.called

            for coro in (
                client.post("/api/containers", json={}),
                client.put("/api/stacks/web/compose", json={}),
                client.delete("/api/containers/123"),
                client.post_sse("/api/stacks/web/deploy", json={}),
                client.put_sse("/api/stacks/web/compose", json={}),
            ):
                with pytest.raises(DockhandAPIError) as exc_info:
                    await coro
                assert exc_info.value.status_code == 403
                assert "DOCKHAND_READ_ONLY" in exc_info.value.detail

            assert not post_route.called
        finally:
            await client.close()

    def test_register_all_tools_annotations_and_read_only_filtering(self):
        """Verify MCP ToolAnnotations on all tools and tool filtering when read_only=True."""
        from mcp.server.fastmcp import FastMCP
        from dockhand_mcp.tools import register_all_tools, is_read_only_tool

        full_mcp = FastMCP("test-full")
        register_all_tools(full_mcp, read_only=False)
        full_tools = full_mcp._tool_manager._tools
        assert len(full_tools) >= 170

        # Verify annotations on representative tools
        assert full_tools["list_containers"].annotations.readOnlyHint is True
        assert full_tools["list_containers"].annotations.destructiveHint is False

        assert full_tools["start_container"].annotations.readOnlyHint is False
        assert full_tools["start_container"].annotations.destructiveHint is False

        assert full_tools["delete_container"].annotations.readOnlyHint is False
        assert full_tools["delete_container"].annotations.destructiveHint is True

        assert full_tools["run_container_exec"].annotations.readOnlyHint is False
        assert full_tools["run_container_exec"].annotations.destructiveHint is True

        # Verify read_only=True only registers read-only tools
        ro_mcp = FastMCP("test-ro")
        register_all_tools(ro_mcp, read_only=True)
        ro_tools = ro_mcp._tool_manager._tools
        assert len(ro_tools) > 0
        assert len(ro_tools) < len(full_tools)
        assert "list_containers" in ro_tools
        assert "get_stack_env" in ro_tools
        assert "delete_container" not in ro_tools
        assert "run_container_exec" not in ro_tools
        assert "create_stack" not in ro_tools
        assert all(tool.annotations.readOnlyHint is True for tool in ro_tools.values())


class TestClientEdgeCases:
    """Tests covering remaining auth, resolution, SSE, and health_check edge paths."""

    @pytest.mark.asyncio
    async def test_concurrent_ensure_authenticated_uses_double_checked_lock(self):
        import asyncio
        from dockhand_mcp.client import DockhandClient

        async with DockhandClient("http://dockhand.test", "admin", "secret") as client:
            login_calls = 0

            async def slow_login(request):
                nonlocal login_calls
                login_calls += 1
                await asyncio.sleep(0.05)
                return Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=abc; Path=/"})

            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(side_effect=slow_login)
                await asyncio.gather(
                    client._auth.ensure_authenticated(client._client),
                    client._auth.ensure_authenticated(client._client),
                )
            assert login_calls == 1

    @pytest.mark.asyncio
    async def test_invalidate_and_retry_noop_with_api_token(self):
        from dockhand_mcp.client import DockhandClient

        async with DockhandClient("http://dockhand.test", api_token="tok_123") as client:
            await client._auth.invalidate_and_retry(client._client, 0)
            assert client._auth.uses_token is True

    @pytest.mark.asyncio
    async def test_login_request_error_raises_auth_error(self):
        import httpx
        from dockhand_mcp.client import DockhandClient, DockhandAuthError

        async with DockhandClient("http://dockhand.test", "admin", "secret") as client:
            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(
                    side_effect=httpx.ConnectError("connection refused")
                )
                with pytest.raises(DockhandAuthError, match="Failed to connect to Dockhand"):
                    await client.get("/api/health")

    @pytest.mark.asyncio
    async def test_resolve_environment_id_error_paths(self, monkeypatch):
        from dockhand_mcp.client import DockhandClient

        async with DockhandClient("http://dockhand.test", api_token="tok_123") as client:
            # Non-integer DOCKHAND_DEFAULT_ENV
            monkeypatch.setenv("DOCKHAND_DEFAULT_ENV", "not-an-int")
            with pytest.raises(ValueError, match="Invalid DOCKHAND_DEFAULT_ENV"):
                await client.resolve_environment_id()

            # Zero and negative DOCKHAND_DEFAULT_ENV must be rejected
            for bad_env in ("0", "-5"):
                monkeypatch.setenv("DOCKHAND_DEFAULT_ENV", bad_env)
                with pytest.raises(ValueError, match="Invalid DOCKHAND_DEFAULT_ENV"):
                    await client.resolve_environment_id()
            monkeypatch.delenv("DOCKHAND_DEFAULT_ENV", raising=False)

            # GET /api/environments fails
            with respx.mock:
                respx.get("http://dockhand.test/api/environments").mock(
                    return_value=Response(500, text="boom")
                )
                with pytest.raises(ValueError, match="Could not automatically resolve default environment"):
                    await client.resolve_environment_id()

            # Empty environments list
            with respx.mock:
                respx.get("http://dockhand.test/api/environments").mock(
                    return_value=Response(200, json=[])
                )
                with pytest.raises(ValueError, match="No environments found"):
                    await client.resolve_environment_id()

    @pytest.mark.asyncio
    async def test_resolve_git_stack_id_error_and_non_dict_paths(self):
        from dockhand_mcp.client import DockhandClient

        async with DockhandClient("http://dockhand.test", api_token="tok_123") as client:
            # GET /api/git/stacks fails
            with respx.mock:
                respx.get("http://dockhand.test/api/git/stacks").mock(
                    return_value=Response(500, text="boom")
                )
                with pytest.raises(ValueError, match="Could not resolve Git stack"):
                    await client.resolve_git_stack_id("radarr")

            # Skips non-dict items in list
            with respx.mock:
                respx.get("http://dockhand.test/api/git/stacks").mock(
                    return_value=Response(200, json=["bad-entry", {"id": 42, "stackName": "radarr"}])
                )
                assert await client.resolve_git_stack_id("radarr") == 42

            # Unexpected non-list API response
            with respx.mock:
                respx.get("http://dockhand.test/api/git/stacks").mock(
                    return_value=Response(200, json={"unexpected": True})
                )
                with pytest.raises(ValueError, match="unexpected API response"):
                    await client.resolve_git_stack_id("radarr")

    @pytest.mark.asyncio
    async def test_request_sse_401_retry_and_error(self):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError

        async with DockhandClient("http://dockhand.test", "admin", "secret") as client:
            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(
                    return_value=Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=abc; Path=/"})
                )
                sse_route = respx.post("http://dockhand.test/api/stacks/app/deploy").mock(
                    side_effect=[
                        Response(401, text="Unauthorized"),
                        Response(
                            200,
                            text='data: {"output": "deployed", "success": true}\n\n',
                            headers={"Content-Type": "text/event-stream"},
                        ),
                    ]
                )
                res = await client.post_sse("/api/stacks/app/deploy")
                assert res == {"success": True, "output": "deployed"}
                assert sse_route.call_count == 2

                respx.post("http://dockhand.test/api/stacks/app/fail").mock(
                    return_value=Response(500, text="deploy exploded")
                )
                with pytest.raises(DockhandAPIError) as exc_info:
                    await client.post_sse("/api/stacks/app/fail")
                assert exc_info.value.status_code == 500

    @pytest.mark.asyncio
    async def test_health_check_plain_text_response(self):
        from dockhand_mcp.client import DockhandClient

        async with DockhandClient("http://dockhand.test", api_token="tok_123") as client:
            with respx.mock:
                respx.get("http://dockhand.test/api/health").mock(
                    return_value=Response(200, text="healthy", headers={"Content-Type": "text/plain"})
                )
                res = await client.health_check()
                assert res == {"status": "healthy", "statusCode": 200}

    @pytest.mark.asyncio
    async def test_env_error_header_raises_503(self):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError

        async with DockhandClient("http://dockhand.test", api_token="tok_123") as client:
            with respx.mock:
                respx.get("http://dockhand.test/api/containers?env=2").mock(
                    return_value=Response(
                        200,
                        json=[],
                        headers={"X-Dockhand-Env-Error": "unreachable"},
                    )
                )
                with pytest.raises(DockhandAPIError) as exc_info:
                    await client.get("/api/containers", params={"env": 2})
                assert exc_info.value.status_code == 503
                assert "unreachable" in exc_info.value.detail

    @pytest.mark.asyncio
    async def test_download_bytes_streaming_retry_truncation_and_errors(self):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError

        async with DockhandClient("http://dockhand.test", "admin", "secret") as client:
            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(
                    return_value=Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=abc; Path=/"})
                )
                # 401 -> re-login -> 200 within cap
                dl_route = respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=csv").mock(
                    side_effect=[
                        Response(401, text="Unauthorized"),
                        Response(
                            200,
                            content=b"CVE,Severity\nCVE-1,high\n",
                            headers={
                                "Content-Type": "text/csv",
                                "Content-Disposition": 'attachment; filename="vulns.csv"',
                            },
                        ),
                    ]
                )
                raw, truncated, headers = await client.download_bytes(
                    "/api/vulnerabilities/export",
                    params={"env": 1, "format": "csv", "unused": None},
                    max_bytes=1024,
                )
                assert dl_route.call_count == 2
                assert truncated is False
                assert raw == b"CVE,Severity\nCVE-1,high\n"
                assert "vulns.csv" in headers["content-disposition"]

                # Truncated when body exceeds max_bytes
                respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=csv").mock(
                    return_value=Response(200, content=b"A" * 50)
                )
                raw_t, trunc_t, _ = await client.download_bytes(
                    "/api/vulnerabilities/export",
                    params={"env": 1, "format": "csv"},
                    max_bytes=20,
                )
                assert trunc_t is True
                assert raw_t == b"A" * 20

                # HTTP 500 error (bounded read stops after 1024 bytes)
                respx.get("http://dockhand.test/api/vulnerabilities/export?env=9").mock(
                    return_value=Response(500, content=b"export failed: " + b"X" * 5000)
                )
                with pytest.raises(DockhandAPIError) as exc_500:
                    await client.download_bytes("/api/vulnerabilities/export", params={"env": 9})
                assert exc_500.value.status_code == 500
                assert exc_500.value.detail.startswith("export failed: ")
                assert len(exc_500.value.detail) == 300

                # X-Dockhand-Env-Error header
                respx.get("http://dockhand.test/api/vulnerabilities/export?env=8").mock(
                    return_value=Response(200, content=b"", headers={"X-Dockhand-Env-Error": "unreachable"})
                )
                with pytest.raises(DockhandAPIError) as exc_env:
                    await client.download_bytes("/api/vulnerabilities/export", params={"env": 8})
                assert exc_env.value.status_code == 503
                assert "unreachable" in exc_env.value.detail

    @pytest.mark.asyncio
    async def test_client_timeouts_and_23h_session_lifetime(self, monkeypatch):
        from datetime import datetime, timedelta, timezone
        from dockhand_mcp.client import DockhandClient, DockhandAuth

        # Default 30s timeout and custom timeout override
        async with DockhandClient("http://dockhand.test", api_token="tok") as default_client:
            assert default_client._client.timeout.read == 30.0
            assert default_client._client.timeout.connect == 10.0

        async with DockhandClient("http://dockhand.test", api_token="tok", timeout=60.0) as custom_client:
            assert custom_client._client.timeout.read == 60.0
            assert custom_client._client.timeout.connect == 10.0

        # SSE uses 300s timeout
        captured_timeouts: list[httpx.Timeout] = []
        async with DockhandClient("http://dockhand.test", api_token="tok") as sse_client:
            orig_request = sse_client._client.request

            async def _spy_request(method, url, **kwargs):
                if "timeout" in kwargs:
                    captured_timeouts.append(kwargs["timeout"])
                return await orig_request(method, url, **kwargs)

            monkeypatch.setattr(sse_client._client, "request", _spy_request)
            with respx.mock:
                respx.post("http://dockhand.test/api/stacks/web/deploy").mock(
                    return_value=Response(
                        200,
                        text='data: {"success": true}\n\n',
                        headers={"Content-Type": "text/event-stream"},
                    )
                )
                await sse_client.post_sse("/api/stacks/web/deploy")
        assert len(captured_timeouts) == 1
        assert captured_timeouts[0].read == 300.0
        assert captured_timeouts[0].connect == 10.0

        # 23-hour proactive session lifetime
        assert DockhandAuth.SESSION_TIMEOUT == timedelta(hours=23)
        async with DockhandClient("http://dockhand.test", "admin", "secret") as auth_client:
            with respx.mock:
                login_route = respx.post("http://dockhand.test/api/auth/login").mock(
                    return_value=Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=abc; Path=/"})
                )
                respx.get("http://dockhand.test/api/health").mock(return_value=Response(200, json={"status": "ok"}))

                await auth_client.health_check()
                assert login_route.call_count == 1
                assert auth_client._auth._is_valid() is True

                # Still valid just before 23h
                auth_client._auth._session_expires_at = datetime.now(timezone.utc) + timedelta(minutes=1)
                await auth_client.health_check()
                assert login_route.call_count == 1

                # Expired after 23h -> proactive re-login before request
                auth_client._auth._session_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                assert auth_client._auth._is_valid() is False
                await auth_client.health_check()
                assert login_route.call_count == 2


class TestJobPollingAndClientDefects:
    """Phase 1 TDD tests: job polling outcomes, download_bytes job support, SSE env error, malformed JSON, no-cookie redaction."""

    @pytest.mark.asyncio
    async def test_poll_job_done_error_cancelled_partial_batch_404_401_and_deadline(self, monkeypatch):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError

        monkeypatch.setattr(DockhandClient, "JOB_POLL_INITIAL_INTERVAL", 0.001)
        monkeypatch.setattr(DockhandClient, "JOB_POLL_MAX_INTERVAL", 0.002)

        async with DockhandClient("http://dockhand.test", "admin", "secret") as client:
            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(
                    return_value=Response(200, json={"ok": True}, headers={"Set-Cookie": "sid=abc; Path=/"})
                )

                # 1. Mutation job: running -> 401 -> re-auth -> done (success)
                respx.post("http://dockhand.test/api/stacks/web/deploy").mock(
                    return_value=Response(200, json={"jobId": "job-ok"})
                )
                poll_ok = respx.get("http://dockhand.test/api/jobs/job-ok").mock(
                    side_effect=[
                        Response(200, json={"id": "job-ok", "status": "running", "lines": [], "result": None}),
                        Response(401, text="Unauthorized"),
                        Response(
                            200,
                            json={
                                "id": "job-ok",
                                "status": "done",
                                "lines": [{"event": "progress", "data": {"line": "pulling..."}}],
                                "result": {"success": True, "output": "deployed"},
                            },
                        ),
                    ]
                )
                res_ok = await client.post_sse("/api/stacks/web/deploy")
                assert res_ok["success"] is True
                assert res_ok["output"] == "deployed"
                assert poll_ok.call_count == 3

                # 2. Job status == error -> success=False
                respx.post("http://dockhand.test/api/stacks/web/down").mock(
                    return_value=Response(200, json={"jobId": "job-err"})
                )
                respx.get("http://dockhand.test/api/jobs/job-err").mock(
                    return_value=Response(
                        200,
                        json={
                            "id": "job-err",
                            "status": "error",
                            "lines": [{"event": "error", "data": {"error": "compose failed"}}],
                            "result": {"error": "compose failed"},
                        },
                    )
                )
                res_err = await client.post_sse("/api/stacks/web/down")
                assert res_err["success"] is False

                # 3. Cancelled job -> success=False
                respx.post("http://dockhand.test/api/vulnerabilities/scan-all").mock(
                    return_value=Response(200, json={"jobId": "job-cancel"})
                )
                respx.get("http://dockhand.test/api/jobs/job-cancel").mock(
                    return_value=Response(
                        200,
                        json={
                            "id": "job-cancel",
                            "status": "done",
                            "lines": [],
                            "result": {"scanned": 1, "total": 5, "cancelled": True},
                        },
                    )
                )
                res_cancel = await client.post_sse("/api/vulnerabilities/scan-all")
                assert res_cancel["success"] is False

                # 4. Partial batch failure (summary.failed > 0) -> success=False
                respx.post("http://dockhand.test/api/batch").mock(
                    return_value=Response(200, json={"jobId": "job-batch"})
                )
                respx.get("http://dockhand.test/api/jobs/job-batch").mock(
                    return_value=Response(
                        200,
                        json={
                            "id": "job-batch",
                            "status": "done",
                            "lines": [],
                            "result": {"type": "complete", "summary": {"total": 2, "success": 1, "failed": 1}},
                        },
                    )
                )
                res_batch = await client.post_sse("/api/batch", json={})
                assert res_batch["success"] is False

                # 5. Read job (GET): returns result unchanged, but {error} raises DockhandAPIError
                respx.get("http://dockhand.test/api/backup/snapshots").mock(
                    return_value=Response(200, json={"jobId": "job-read-ok"})
                )
                respx.get("http://dockhand.test/api/jobs/job-read-ok").mock(
                    return_value=Response(
                        200,
                        json={"id": "job-read-ok", "status": "done", "lines": [], "result": [{"id": "snap1"}]},
                    )
                )
                assert await client.get("/api/backup/snapshots") == [{"id": "snap1"}]

                respx.get("http://dockhand.test/api/backup/snapshots").mock(
                    return_value=Response(200, json={"jobId": "job-read-err"})
                )
                respx.get("http://dockhand.test/api/jobs/job-read-err").mock(
                    return_value=Response(
                        200,
                        json={"id": "job-read-err", "status": "done", "lines": [], "result": {"error": "repo locked"}},
                    )
                )
                with pytest.raises(DockhandAPIError, match="repo locked"):
                    await client.get("/api/backup/snapshots")

                # 6. 404 expired/missing job raises DockhandAPIError(404)
                respx.post("http://dockhand.test/api/images/pull").mock(
                    return_value=Response(200, json={"jobId": "job-404"})
                )
                respx.get("http://dockhand.test/api/jobs/job-404").mock(
                    return_value=Response(404, json={"error": "Job not found"})
                )
                with pytest.raises(DockhandAPIError) as exc_404:
                    await client.post("/api/images/pull", json={"image": "nginx"})
                assert exc_404.value.status_code == 404

                # 7. Deadline exceeded returns pending=True, success=False, never re-sends mutation
                monkeypatch.setattr(DockhandClient, "JOB_POLL_DEADLINE_SECONDS", 0.005)
                post_route = respx.post("http://dockhand.test/api/backup/restore").mock(
                    return_value=Response(200, json={"jobId": "job-slow"})
                )
                respx.get("http://dockhand.test/api/jobs/job-slow").mock(
                    return_value=Response(200, json={"id": "job-slow", "status": "running", "lines": [], "result": None})
                )
                res_pending = await client.post_sse("/api/backup/restore", json={})
                assert res_pending == {"success": False, "pending": True, "jobId": "job-slow"}
                assert post_route.call_count == 1

                # 8. download_bytes polls jobResult JSON for snapshot dump inline preview
                monkeypatch.setattr(DockhandClient, "JOB_POLL_DEADLINE_SECONDS", 5.0)
                respx.get("http://dockhand.test/api/backup/snapshots/s1/dump").mock(
                    return_value=Response(200, json={"jobId": "job-dump"})
                )
                respx.get("http://dockhand.test/api/jobs/job-dump").mock(
                    return_value=Response(
                        200,
                        json={"id": "job-dump", "status": "done", "lines": [], "result": {"content": "hello world"}},
                    )
                )
                raw, trunc, _ = await client.download_bytes("/api/backup/snapshots/s1/dump", max_bytes=1024)
                assert trunc is False
                assert b"hello world" in raw

    @pytest.mark.asyncio
    async def test_sse_env_error_malformed_json_and_login_no_cookie_redaction(self):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError, DockhandAuthError

        async with DockhandClient("http://dockhand.test", api_token="tok") as client:
            with respx.mock:
                # _request_sse must honor X-Dockhand-Env-Error
                respx.post("http://dockhand.test/api/stacks/web/deploy").mock(
                    return_value=Response(
                        200,
                        text='data: {"success": true}\n\n',
                        headers={"Content-Type": "text/event-stream", "X-Dockhand-Env-Error": "unreachable"},
                    )
                )
                with pytest.raises(DockhandAPIError) as exc_env:
                    await client.post_sse("/api/stacks/web/deploy")
                assert exc_env.value.status_code == 503
                assert "unreachable" in exc_env.value.detail

                # Malformed JSON must raise redacted DockhandAPIError, not raw JSONDecodeError
                respx.get("http://dockhand.test/api/bad-json").mock(
                    return_value=Response(
                        200,
                        text='{"broken": DB_PASSWORD=supersecret',
                        headers={"Content-Type": "application/json"},
                    )
                )
                with pytest.raises(DockhandAPIError) as exc_bad:
                    await client.get("/api/bad-json")
                assert "supersecret" not in exc_bad.value.detail
                assert "Malformed JSON" in exc_bad.value.detail

                # No-cookie login error must redact response text
        async with DockhandClient("http://dockhand.test", "admin", "secret") as login_client:
            with respx.mock:
                respx.post("http://dockhand.test/api/auth/login").mock(
                    return_value=Response(200, text="DB_PASSWORD=leaked_login_pw")
                )
                with pytest.raises(DockhandAuthError) as exc_auth:
                    await login_client.get("/api/health")
                assert "leaked_login_pw" not in str(exc_auth.value)
                assert "***REDACTED***" in str(exc_auth.value)

    @pytest.mark.asyncio
    async def test_job_normalization_and_download_edge_cases(self):
        from dockhand_mcp.client import DockhandClient, DockhandAPIError

        # Read job with status=error raises DockhandAPIError(500)
        with pytest.raises(DockhandAPIError, match="disk full"):
            DockhandClient._normalize_job_outcome(
                {"status": "error", "result": {"error": "disk full"}, "lines": []},
                "GET",
                "/api/backup/snapshots",
                is_read=True,
            )

        # Mutation job lines covering non-dict entry, success=False, type=error, cancelled, summary.failed, non-dict result
        res_non_dict = DockhandClient._normalize_job_outcome(
            {
                "status": "done",
                "lines": [
                    "ignored-non-dict",
                    {"event": "progress", "data": {"output": "step1", "success": False, "type": "error", "cancelled": True, "summary": {"failed": 1}}},
                ],
                "result": "raw-text-result",
            },
            "POST",
            "/api/batch",
            is_read=False,
        )
        assert res_non_dict["success"] is False
        assert res_non_dict["result"] == "raw-text-result"
        assert "step1" in res_non_dict["output"]

        # Mutation job result dict with success=False and status=error
        res_dict_fail = DockhandClient._normalize_job_outcome(
            {"status": "done", "lines": [], "result": {"success": False, "status": "error"}},
            "POST",
            "/api/stacks/web/deploy",
            is_read=False,
        )
        assert res_dict_fail["success"] is False

        # Top-level job error preserved when result is None and lines are empty
        res_top_err = DockhandClient._normalize_job_outcome(
            {"status": "error", "error": "compose failed", "lines": [], "result": None},
            "POST",
            "/api/stacks/web/deploy",
            is_read=False,
        )
        assert res_top_err["success"] is False
        assert "compose failed" in res_top_err["output"]

        async with DockhandClient("http://dockhand.test", api_token="tok") as client:
            with respx.mock:
                # download_bytes with invalid JSON Content-Type falls back to raw bytes
                respx.get("http://dockhand.test/api/bad-dl").mock(
                    return_value=Response(200, content=b"{invalid", headers={"Content-Type": "application/json"})
                )
                raw, trunc, _ = await client.download_bytes("/api/bad-dl", max_bytes=1024)
                assert raw == b"{invalid"
                assert trunc is False

                # _poll_job with non-dict JSON payload raises 502
                respx.post("http://dockhand.test/api/images/pull").mock(
                    return_value=Response(200, json={"jobId": "job-list"})
                )
                respx.get("http://dockhand.test/api/jobs/job-list").mock(
                    return_value=Response(200, json=["not-a-dict"])
                )
                with pytest.raises(DockhandAPIError) as exc_502:
                    await client.post("/api/images/pull", json={"image": "nginx"})
                assert exc_502.value.status_code == 502



