import pytest
import respx
from httpx import Response
from dockhand_mcp.tools.registries import list_registries

class MockContext:
    def __init__(self, client):
        class LifespanContext:
            def __init__(self, client):
                self.lifespan_context = {"dockhand": client}
        self.request_context = LifespanContext(client)

@pytest.mark.asyncio
async def test_list_registries_strips_passwords(mock_client):
    mock_ctx = MockContext(mock_client)
    
    mock_data = [
        {
            "Id": 1, 
            "Name": "Docker Hub", 
            "Username": "myuser", 
            "Password": "supersecretpassword",
            "Type": "dockerhub"
        }
    ]
    
    with respx.mock:
        respx.get("http://dockhand.test/api/registries").mock(return_value=Response(200, json=mock_data))
        
        result = await list_registries(environment_id=1, ctx=mock_ctx)
        
        assert len(result) == 1
        assert result[0]["Id"] == 1
        assert result[0]["Username"] == "myuser"
        # The crucial security assertion: password must NOT be in the compact output
        assert "Password" not in result[0]
        assert "password" not in result[0]

        # Test non-list branch & positional env compat
        respx.get("http://dockhand.test/api/registries").mock(return_value=Response(200, json={"error": "not found"}))
        non_list_res = await list_registries(2, mock_ctx)  # type: ignore[arg-type]
        assert non_list_res == {"error": "not found"}


@pytest.mark.asyncio
async def test_update_registry_strips_passwords(mock_client):
    from dockhand_mcp.tools.registries import update_registry
    mock_ctx = MockContext(mock_client)
    mock_resp = {
        "id": 1,
        "name": "GHCR",
        "url": "https://ghcr.io",
        "username": "octocat",
        "password": "ghp_super_secret_token",
    }
    with respx.mock:
        route = respx.put("http://dockhand.test/api/registries/1").mock(
            return_value=Response(200, json=mock_resp)
        )
        result = await update_registry(
            1,
            mock_ctx,
            name="GHCR",
            url="https://ghcr.io",
            username="octocat",
            password="ghp_super_secret_token",
        )
        assert route.called
        assert result["Id"] == 1
        assert result["Name"] == "GHCR"
        assert result["Username"] == "octocat"
        assert "password" not in result
        assert "Password" not in result
        assert "ghp_super_secret_token" not in str(result)

        # Legacy positional (environment_id, registry_id, ctx) compatibility
        legacy_result = await update_registry(1, 1, mock_ctx)  # type: ignore[arg-type]
        assert legacy_result["Id"] == 1


@pytest.mark.asyncio
async def test_get_create_delete_test_registry_strip_passwords(mock_client):
    from dockhand_mcp.tools.registries import get_registry, create_registry, delete_registry, test_registry
    mock_ctx = MockContext(mock_client)
    mock_resp = {
        "id": 2,
        "name": "GitLab",
        "url": "https://registry.gitlab.com",
        "username": "gluser",
        "password": "glpat_secret_password",
        "type": "gitlab",
    }
    with respx.mock:
        get_route = respx.get("http://dockhand.test/api/registries/2").mock(
            return_value=Response(200, json=mock_resp)
        )
        create_route = respx.post("http://dockhand.test/api/registries").mock(
            return_value=Response(200, json=mock_resp)
        )
        test_route = respx.post("http://dockhand.test/api/registries/test").mock(
            return_value=Response(200, json={"success": True})
        )
        del_route = respx.delete("http://dockhand.test/api/registries/2").mock(
            return_value=Response(200, json={"deleted": True})
        )

        fetched = await get_registry(1, 2, mock_ctx)  # type: ignore[arg-type]
        assert get_route.called
        assert fetched["Name"] == "GitLab"
        assert "glpat_secret_password" not in str(fetched)

        created = await create_registry(
            name="GitLab",
            url="https://registry.gitlab.com",
            ctx=mock_ctx,
            username="gluser",
            password="glpat_secret_password",
        )
        assert create_route.called
        assert "glpat_secret_password" not in str(created)

        tested = await test_registry(1, 2, mock_ctx)  # type: ignore[arg-type]
        assert test_route.called
        assert tested["success"] is True

        deleted = await delete_registry(1, 2, mock_ctx)  # type: ignore[arg-type]
        assert del_route.called
        assert deleted["deleted"] is True


@pytest.mark.asyncio
async def test_dhi_catalog_categories_and_details_v1_0_62(mock_client):
    from dockhand_mcp.tools.registries import (
        browse_dhi_catalog,
        list_dhi_categories,
        get_dhi_image_details,
        _compact_dhi_item,
    )
    from dockhand_mcp.tools import get_tool_annotations

    for tool_name in ("browse_dhi_catalog", "list_dhi_categories", "get_dhi_image_details"):
        ann = get_tool_annotations(tool_name)
        assert ann.readOnlyHint is True
        assert ann.destructiveHint is False

    assert _compact_dhi_item("raw-item") == "raw-item"

    mock_ctx = MockContext(mock_client)
    catalog_payload = {
        "total": 42,
        "from": 0,
        "results": [
            {
                "slug": "python",
                "repo": "python",
                "name": "Python",
                "description": "Hardened Python runtime " + ("A" * 200),
                "logoUrl": "https://hub.docker.com/logo.png",
                "pullCount": "10M+",
                "rawPullCount": 10_000_000,
                "architectures": ["amd64", "arm64"],
                "categories": ["Languages & Frameworks"],
                "tools": ["pip", "openssl"],
                "facets": {"fips": True, "stig": True, "enterprise": False},
            }
        ],
    }
    included_payload = {
        "cves": {"critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0, "total": 1},
        "vex": {"affected": 0, "fixed": 2, "notAffected": 1, "underInvestigation": 0},
        "sbom": {"cyclonedx": True, "spdx": True},
        "slsaLevel": 3,
        "scans": {"secrets": True, "virus": True},
        "changelog": True,
        "sources": True,
    }

    with respx.mock:
        cat_route = respx.get(
            "http://dockhand.test/api/registry/dhi/catalog?registry=4&from=0&size=20&query=python&category=Security"
        ).mock(return_value=Response(200, json=catalog_payload))
        full_route = respx.get(
            "http://dockhand.test/api/registry/dhi/catalog?registry=4&from=10&size=5"
        ).mock(return_value=Response(200, json=catalog_payload))
        cats_route = respx.get("http://dockhand.test/api/registry/dhi/categories").mock(
            return_value=Response(200, json={"categories": [{"name": "Security", "slug": "security"}]})
        )
        inc_route = respx.get(
            "http://dockhand.test/api/registry/dhi/included?registry=4&repo=python&tag=3.13"
        ).mock(return_value=Response(200, json=included_payload))

        # Default compact mode strips logoUrl/rawPullCount/tools and truncates long description
        compact_res = await browse_dhi_catalog(
            registry_id=4,
            ctx=mock_ctx,
            query=" python ",
            category=" Security ",
        )
        assert cat_route.called
        assert compact_res["total"] == 42
        item = compact_res["results"][0]
        assert item["repo"] == "python"
        assert item["facets"]["fips"] is True
        assert "logoUrl" not in item
        assert "rawPullCount" not in item
        assert "tools" not in item
        assert item["description"].endswith("...")
        assert len(item["description"]) <= 163

        # compact=False preserves raw upstream item fields
        full_res = await browse_dhi_catalog(
            registry_id=4, ctx=mock_ctx, offset=10, limit=5, compact=False
        )
        assert full_route.called
        assert full_res["results"][0]["logoUrl"] == "https://hub.docker.com/logo.png"

        cats = await list_dhi_categories(ctx=mock_ctx)
        assert cats_route.called
        assert cats["categories"][0]["slug"] == "security"

        details = await get_dhi_image_details(registry_id=4, repo=" python ", tag=" 3.13 ", ctx=mock_ctx)
        assert inc_route.called
        assert details["slsaLevel"] == 3
        assert details["cves"]["critical"] == 0

    # Validation guardrails
    with pytest.raises(ValueError, match="Invalid 'registry_id'"):
        await browse_dhi_catalog(0, ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid 'offset'"):
        await browse_dhi_catalog(4, ctx=mock_ctx, offset=-1)
    with pytest.raises(ValueError, match="Invalid 'limit'"):
        await browse_dhi_catalog(4, ctx=mock_ctx, limit=101)
    with pytest.raises(ValueError, match="Invalid 'registry_id'"):
        await get_dhi_image_details(0, "python", "3.13", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'repo'"):
        await get_dhi_image_details(4, "  ", "3.13", ctx=mock_ctx)
    with pytest.raises(ValueError, match="'tag'"):
        await get_dhi_image_details(4, "python", "", ctx=mock_ctx)


@pytest.mark.asyncio
async def test_dhi_tools_fastmcp_dispatch_and_strict_int(mock_client):
    from contextlib import asynccontextmanager
    from mcp.server.fastmcp import FastMCP
    from mcp.shared.memory import create_connected_server_and_client_session
    from dockhand_mcp.tools import register_all_tools

    @asynccontextmanager
    async def _lifespan(_server):
        yield {"dockhand": mock_client}

    mcp = FastMCP("test-dhi-strict", lifespan=_lifespan)
    register_all_tools(mcp, read_only=True)

    with respx.mock(assert_all_called=False) as router:
        route = router.get("http://dockhand.test/api/registry/dhi/catalog?registry=4&from=0&size=20").respond(
            200,
            json={"total": 0, "from": 0, "results": []},
        )
        async with create_connected_server_and_client_session(mcp._mcp_server) as session:
            # StrictInt rejects boolean limit before any HTTP call
            bad = await session.call_tool(
                "browse_dhi_catalog",
                {"registry_id": 4, "limit": True},
            )
            assert bad.isError is True
            assert "limit" in bad.content[0].text
            assert not route.called

            # Valid integer dispatches in read-only mode
            ok = await session.call_tool(
                "browse_dhi_catalog",
                {"registry_id": 4},
            )
            assert ok.isError is False
            assert route.called

