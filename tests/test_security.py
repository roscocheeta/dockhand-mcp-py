import pytest
import respx
from httpx import Response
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
async def test_list_vulnerabilities(mock_client, mock_ctx):
    from dockhand_mcp.tools.security import list_vulnerabilities
    with respx.mock:
        route = respx.get(
            "http://dockhand.test/api/vulnerabilities?env=1&limit=50&offset=0"
        ).mock(return_value=Response(200, json={"findings": [{"id": "CVE-123"}], "total": 1}))
        result = await list_vulnerabilities(1, mock_ctx)
        assert route.called
        assert result == {"findings": [{"id": "CVE-123"}], "total": 1}

        filtered_route = respx.get(
            "http://dockhand.test/api/vulnerabilities?env=1&limit=10&offset=5&q=openssl&severity=high&image=nginx&container=web&stack=prod"
        ).mock(return_value=Response(200, json={"findings": [], "total": 0}))
        filtered = await list_vulnerabilities(
            environment_id=1,
            ctx=mock_ctx,
            limit=10,
            offset=5,
            q=" openssl ",
            severity="high",
            image="nginx",
            container="web",
            stack="prod",
        )
        assert filtered_route.called
        assert filtered == {"findings": [], "total": 0}

    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await list_vulnerabilities(1, mock_ctx, limit=0)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await list_vulnerabilities(1, mock_ctx, offset=-1)

@pytest.mark.asyncio
async def test_scan_image(mock_client):
    from dockhand_mcp.tools.security import scan_image
    mock_ctx = MockContext(mock_client)
    
    with respx.mock:
        route = respx.post('http://dockhand.test/api/images/scan?env=1').mock(
            return_value=Response(200, json={'jobId': '123'})
        )
        respx.get('http://dockhand.test/api/jobs/123').mock(
            return_value=Response(200, json={'id': '123', 'status': 'done', 'lines': [], 'result': {'success': True, 'scanned': 1}})
        )
        
        result = await scan_image(
            environment_id=1,
            image_name='nginx:latest',
            ctx=mock_ctx,
            scanner='trivy'
        )
        
        assert route.called
        import json
        payload = json.loads(route.calls.last.request.content)
        assert payload['imageName'] == 'nginx:latest'
        assert payload['scanner'] == 'trivy'
        assert result['success'] is True


@pytest.mark.asyncio
async def test_vulnerability_counts_and_scans(mock_client, mock_ctx):
    from dockhand_mcp.tools.security import (
        get_vulnerability_count,
        scan_all_vulnerabilities,
        list_image_scans,
    )
    with respx.mock:
        count_route = respx.get("http://dockhand.test/api/vulnerabilities/count?env=1").mock(
            return_value=Response(200, json={"total": 4, "summary": {"critical": 1, "high": 3}})
        )
        grouped_route = respx.get("http://dockhand.test/api/vulnerabilities/count?groupBy=container&env=1").mock(
            return_value=Response(
                200,
                json={"groupBy": "container", "groups": [{"id": "c1", "name": "web", "critical": 1, "total": 4}]},
            )
        )
        scan_all_route = respx.post("http://dockhand.test/api/vulnerabilities/scan-all?env=1").mock(
            return_value=Response(200, json={"jobId": "123"})
        )
        respx.get("http://dockhand.test/api/jobs/123").mock(
            return_value=Response(200, json={"id": "123", "status": "done", "lines": [], "result": {"scanned": 3, "total": 3}})
        )
        list_scans_route = respx.get("http://dockhand.test/api/images/scan?image=img1&env=1").mock(
            return_value=Response(200, json={"found": True, "result": {"image": "nginx:latest", "status": "completed"}})
        )

        cnt = await get_vulnerability_count(1, mock_ctx)
        assert count_route.called
        assert cnt["summary"]["critical"] == 1

        grouped = await get_vulnerability_count(environment_id=1, ctx=mock_ctx, group_by="Container")
        assert grouped_route.called
        assert grouped["groupBy"] == "container"
        assert grouped["groups"][0]["name"] == "web"

        with pytest.raises(ValueError, match="Invalid group_by"):
            await get_vulnerability_count(environment_id=1, ctx=mock_ctx, group_by="node")

        sa = await scan_all_vulnerabilities(1, mock_ctx)
        assert scan_all_route.called
        assert sa["success"] is True
        assert sa["scanned"] == 3

        scans = await list_image_scans(1, "img1", mock_ctx)
        assert list_scans_route.called
        assert scans["found"] is True
        assert scans["result"]["image"] == "nginx:latest"

        scanner_route = respx.get("http://dockhand.test/api/images/scan?image=img1&env=1&scanner=trivy").mock(
            return_value=Response(200, json={"found": True, "result": {}})
        )
        assert (await list_image_scans("img1", mock_ctx, environment_id=1, scanner="trivy"))["found"] is True
        assert scanner_route.called


@pytest.mark.asyncio
async def test_security_positional_arg_swaps(mock_client, mock_ctx):
    from dockhand_mcp.tools.security import list_vulnerabilities, scan_image

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "default", "isDefault": True}])
        )
        respx.get("http://dockhand.test/api/vulnerabilities?env=1&limit=50&offset=0").mock(
            return_value=Response(200, json={"findings": [], "total": 0})
        )
        assert await list_vulnerabilities(mock_ctx) == {"findings": [], "total": 0}

        respx.post("http://dockhand.test/api/images/scan?env=1").mock(
            return_value=Response(200, json={"jobId": "456"})
        )
        respx.get("http://dockhand.test/api/jobs/456").mock(
            return_value=Response(200, json={"id": "456", "status": "done", "lines": [], "result": {"success": True}})
        )
        assert (await scan_image(1, "nginx:latest", mock_ctx))["success"] is True  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_multi_env_vulnerabilities_v1_0_61(mock_client, mock_ctx):
    from dockhand_mcp.tools.security import (
        list_vulnerabilities,
        get_vulnerability_count,
        scan_all_vulnerabilities,
    )

    with respx.mock:
        list_multi = respx.get(
            "http://dockhand.test/api/vulnerabilities?env=1%2C2&limit=50&offset=0"
        ).mock(
            return_value=Response(
                200,
                json={"findings": [{"cve": "CVE-2026-0001", "envId": 1, "envName": "local"}], "total": 1},
            )
        )
        list_single = respx.get(
            "http://dockhand.test/api/vulnerabilities?env=3&limit=50&offset=0"
        ).mock(return_value=Response(200, json={"findings": [], "total": 0}))
        count_multi = respx.get("http://dockhand.test/api/vulnerabilities/count?env=1%2C2").mock(
            return_value=Response(200, json={"total": 7, "summary": {"critical": 2, "high": 5}})
        )
        count_single_grouped = respx.get(
            "http://dockhand.test/api/vulnerabilities/count?groupBy=image&env=1"
        ).mock(return_value=Response(200, json={"groupBy": "image", "groups": []}))
        scan_multi = respx.post("http://dockhand.test/api/vulnerabilities/scan-all?env=1%2C2").mock(
            return_value=Response(
                200,
                text='data: {"output": "scanning..."}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )

        # Deduplicates preserving order
        res = await list_vulnerabilities(ctx=mock_ctx, environment_ids=[1, 2, 1])
        assert list_multi.called
        assert res["total"] == 1

        # Single ID in environment_ids resolves as integer
        res_single = await list_vulnerabilities(ctx=mock_ctx, environment_ids=[3])
        assert list_single.called
        assert res_single["total"] == 0

        cnt_multi = await get_vulnerability_count(ctx=mock_ctx, environment_ids=[1, 2])
        assert count_multi.called
        assert cnt_multi["total"] == 7

        cnt_single_grp = await get_vulnerability_count(
            ctx=mock_ctx, environment_ids=[1], group_by="image"
        )
        assert count_single_grouped.called
        assert cnt_single_grp["groupBy"] == "image"

        scan_res = await scan_all_vulnerabilities(ctx=mock_ctx, environment_ids=[1, 2])
        assert scan_multi.called
        assert scan_res["success"] is True

    # Validation edge cases
    with pytest.raises(ValueError, match="not both"):
        await list_vulnerabilities(environment_id=1, ctx=mock_ctx, environment_ids=[1, 2])
    with pytest.raises(ValueError, match="non-empty list"):
        await list_vulnerabilities(ctx=mock_ctx, environment_ids=[])
    with pytest.raises(ValueError, match="cannot exceed 500"):
        await list_vulnerabilities(ctx=mock_ctx, environment_ids=list(range(501)))
    with pytest.raises(ValueError, match="Invalid environment ID"):
        await list_vulnerabilities(ctx=mock_ctx, environment_ids=[1, -2])
    with pytest.raises(ValueError, match="Invalid environment ID"):
        await list_vulnerabilities(ctx=mock_ctx, environment_ids=[True])  # type: ignore[list-item]
    with pytest.raises(ValueError, match="only supported for a single environment"):
        await get_vulnerability_count(ctx=mock_ctx, environment_ids=[1, 2], group_by="container")


@pytest.mark.asyncio
async def test_export_vulnerabilities_inline_and_file(mock_client, mock_ctx, tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from dockhand_mcp.tools.security import (
        export_vulnerabilities,
        _sanitize_export_filename,
        _resolve_export_target,
        _count_export_rows,
    )
    from dockhand_mcp.tools import get_tool_annotations

    ann = get_tool_annotations("export_vulnerabilities")
    assert ann.readOnlyHint is False
    assert ann.destructiveHint is True

    from mcp.server.fastmcp import FastMCP
    from dockhand_mcp.tools import register_all_tools
    ro_mcp = FastMCP("test-ro-export")
    register_all_tools(ro_mcp, read_only=True)
    assert "export_vulnerabilities" in ro_mcp._tool_manager._tools
    assert ro_mcp._tool_manager._tools["export_vulnerabilities"].annotations.readOnlyHint is True

    csv_payload = b"CVE,Severity,Package\nCVE-2026-0001,critical,openssl\nCVE-2026-0002,high,curl\n"
    json_payload = json.dumps(
        {"summary": {"total": 1}, "findings": [{"cve": "CVE-2026-0001", "severity": "critical"}]}
    ).encode("utf-8")

    with respx.mock:
        # 1. Inline CSV with filters and multi-env
        csv_route = respx.get(
            "http://dockhand.test/api/vulnerabilities/export?env=1%2C2&format=csv&severity=critical&stack=prod"
        ).mock(return_value=Response(200, content=csv_payload, headers={"Content-Type": "text/csv"}))
        res_csv = await export_vulnerabilities(
            ctx=mock_ctx,
            format="CSV",
            severity=" critical ",
            stack="prod",
            environment_ids=[1, 2],
        )
        assert csv_route.called
        assert res_csv["truncated"] is False
        assert res_csv["format"] == "csv"
        assert res_csv["rows"] == 2
        assert "CVE-2026-0001" in res_csv["content"]

        # 2. Inline JSON within cap
        respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=json").mock(
            return_value=Response(200, content=json_payload, headers={"Content-Type": "application/json"})
        )
        res_json = await export_vulnerabilities(environment_id=1, ctx=mock_ctx, format="json")
        assert res_json["truncated"] is False
        assert res_json["rows"] == 1

        # 3. Inline CSV truncated (drops partial trailing line)
        respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=csv").mock(
            return_value=Response(200, content=csv_payload)
        )
        res_trunc = await export_vulnerabilities(environment_id=1, ctx=mock_ctx, format="csv", max_bytes=45)
        assert res_trunc["truncated"] is True
        assert res_trunc["maxBytes"] == 45
        assert res_trunc["preview"] == "CVE,Severity,Package"
        assert "DOCKHAND_EXPORT_DIR" in res_trunc["hint"]

        # 4. Save to file using Content-Disposition filename
        monkeypatch.setenv("DOCKHAND_EXPORT_DIR", str(tmp_path))
        respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=csv").mock(
            return_value=Response(
                200,
                content=csv_payload,
                headers={"Content-Disposition": 'attachment; filename="vulns-local-2026-12-16"'},
            )
        )
        saved_cd = await export_vulnerabilities(environment_id=1, ctx=mock_ctx, format="csv", save_to_file=True)
        assert saved_cd["saved"] is True
        assert saved_cd["filename"] == "vulns-local-2026-12-16.csv"
        assert saved_cd["bytes"] == len(csv_payload)
        assert Path(saved_cd["path"]).read_bytes() == csv_payload

        # 5. Save to file with explicit custom filename (auto-appends .json)
        respx.get("http://dockhand.test/api/vulnerabilities/export?env=1&format=json").mock(
            return_value=Response(200, content=json_payload)
        )
        saved_custom = await export_vulnerabilities(
            environment_id=1,
            ctx=mock_ctx,
            format="json",
            save_to_file=True,
            filename="audit-report",
        )
        assert saved_custom["filename"] == "audit-report.json"
        assert Path(saved_custom["path"]).read_bytes() == json_payload

        # 6. Save to file exceeding _MAX_FILE_EXPORT_BYTES fails without leaving temp or target file
        monkeypatch.setattr("dockhand_mcp.tools.security._MAX_FILE_EXPORT_BYTES", 10)
        with pytest.raises(ValueError, match="maximum file size limit"):
            await export_vulnerabilities(
                environment_id=1, ctx=mock_ctx, format="json", save_to_file=True, filename="too-big.json"
            )
        assert not (tmp_path / "too-big.json").exists()
        assert not list(tmp_path.glob(".dockhand-export-*.tmp"))

    # Validation & security guardrails
    with pytest.raises(ValueError, match="Invalid format"):
        await export_vulnerabilities(1, mock_ctx, format="xml")
    with pytest.raises(ValueError, match="Invalid 'max_bytes'"):
        await export_vulnerabilities(1, mock_ctx, max_bytes=0)
    with pytest.raises(ValueError, match="only be specified when save_to_file=True"):
        await export_vulnerabilities(1, mock_ctx, filename="out.csv")

    monkeypatch.delenv("DOCKHAND_EXPORT_DIR", raising=False)
    with pytest.raises(ValueError, match="DOCKHAND_EXPORT_DIR"):
        await export_vulnerabilities(1, mock_ctx, save_to_file=True)

    # Read-only mode blocks save_to_file
    monkeypatch.setattr(mock_client, "_read_only", True)
    with pytest.raises(ValueError, match="DOCKHAND_READ_ONLY"):
        await export_vulnerabilities(1, mock_ctx, save_to_file=True)
    monkeypatch.setattr(mock_client, "_read_only", False)

    # Filename sanitization & fallback
    assert _sanitize_export_filename(None, None, "csv") == "vulnerabilities-export.csv"
    assert _sanitize_export_filename("report.csv", None, "csv") == "report.csv"
    assert _sanitize_export_filename(None, 'attachment; filename="ok.csv"', "csv") == "ok.csv"
    for bad_name in ("../escape.csv", "sub/file.csv", "sub\\file.csv", ".hidden.csv", "bad name!.csv", ""):
        with pytest.raises(ValueError, match="Invalid filename"):
            _sanitize_export_filename(bad_name, None, "csv")

    # _resolve_export_target defense-in-depth checks (traversal & symlink)
    with pytest.raises(ValueError, match="escapes DOCKHAND_EXPORT_DIR"):
        _resolve_export_target(str(tmp_path), "../escape.csv")

    monkeypatch.setattr(Path, "is_symlink", lambda self: True)
    with pytest.raises(ValueError, match="Refusing to overwrite symlink"):
        _resolve_export_target(str(tmp_path), "link.csv")
    monkeypatch.undo()

    # _count_export_rows edge cases (invalid JSON and JSON without findings list)
    assert _count_export_rows(b"{not-json", "json") is None
    assert _count_export_rows(b'{"other": 1}', "json") is None


@pytest.mark.asyncio
async def test_export_vulnerabilities_fastmcp_rejects_bool_max_bytes():
    from mcp.server.fastmcp import FastMCP
    from mcp.server.fastmcp.exceptions import ToolError
    from dockhand_mcp.tools import register_all_tools

    mcp = FastMCP("test-export-strict")
    register_all_tools(mcp, read_only=False)

    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, content=b"")
        with pytest.raises(ToolError):
            await mcp.call_tool(
                "export_vulnerabilities",
                {"environment_id": 1, "max_bytes": True},
            )
        assert not route.called




