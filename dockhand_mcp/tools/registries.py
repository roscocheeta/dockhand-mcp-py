"""
Docker Registry management tools.
"""

from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from pydantic import StrictInt

from dockhand_mcp.utils import encode_path, redact_url_credentials, strip_nulls, validate_http_url

_MAX_DHI_CATALOG_LIMIT = 100
_DHI_DESC_MAX_CHARS = 160


def _compact_registry(r: dict) -> dict:
    """Keep only essential fields, redact URL credentials, and strip passwords."""
    raw_url = r.get("Url") or r.get("url")
    compact = {
        "Id": r.get("Id") or r.get("id"),
        "Name": r.get("Name") or r.get("name"),
        "Url": redact_url_credentials(raw_url) if isinstance(raw_url, str) else raw_url,
        "Username": r.get("Username") or r.get("username"),
        "Type": r.get("Type") or r.get("type"),
        "EnvironmentId": r.get("EnvironmentId") or r.get("environmentId"),
    }
    return compact


async def list_registries(ctx: Context = None, environment_id: int | None = None) -> list:
    """List all global Docker registries configured in Dockhand."""
    if isinstance(ctx, int):
        environment_id, ctx = ctx, environment_id  # type: ignore[assignment]
    client = ctx.request_context.lifespan_context["dockhand"]
    registries = await client.get("/api/registries")
    if isinstance(registries, list):
        return [_compact_registry(r) for r in registries]
    return registries

async def create_registry(
    name: str,
    url: str,
    ctx: Context = None,
    username: str | None = None,
    password: str | None = None,
    is_default: bool = False,
    environment_id: int | None = None,
) -> dict:
    """Create a new global container registry connection.

    ⚠️ SECURITY WARNING: Passing password exposes it in plain text in chat history.
    For production credentials, create the registry via the Dockhand web UI instead.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict = {
        "name": name,
        "url": validate_http_url(url, "registry URL"),
        "isDefault": is_default,
    }
    if username:
        body["username"] = username
    if password:
        body["password"] = password

    reg = await client.post("/api/registries", json=body)
    return _compact_registry(reg)

async def update_registry(
    registry_id: int,
    ctx: Context = None,
    name: str | None = None,
    url: str | None = None,
    username: str | None = None,
    password: str | None = None,
    environment_id: int | None = None,
) -> dict:
    """Update an existing global registry connection.

    ⚠️ SECURITY WARNING: Passing password exposes it in plain text in chat history.
    For production credentials, update the registry via the Dockhand web UI instead.
    """
    if isinstance(ctx, int):
        _environment_id, registry_id, ctx, name = registry_id, ctx, name, None  # type: ignore[assignment]
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {}
    if name:
        body["name"] = name
    if url:
        body["url"] = validate_http_url(url, "registry URL")
    if username:
        body["username"] = username
    if password:
        body["password"] = password

    reg = await client.put(
        f"/api/registries/{encode_path(str(registry_id))}",
        json=body,
    )
    return _compact_registry(reg) if isinstance(reg, dict) else reg

async def delete_registry(
    registry_id: int,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Delete a global Docker registry configuration."""
    if isinstance(ctx, int):
        environment_id, registry_id, ctx = registry_id, ctx, environment_id  # type: ignore[assignment]
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(
        f"/api/registries/{encode_path(str(registry_id))}",
    )

async def test_registry(
    registry_id: int,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Test connection/authentication to a global Docker registry."""
    if isinstance(ctx, int):
        environment_id, registry_id, ctx = registry_id, ctx, environment_id  # type: ignore[assignment]
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        "/api/registries/test",
        json={"registryId": registry_id},
    )

async def get_registry(
    registry_id: int,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Get details for a specific global Docker registry."""
    if isinstance(ctx, int):
        environment_id, registry_id, ctx = registry_id, ctx, environment_id  # type: ignore[assignment]
    client = ctx.request_context.lifespan_context["dockhand"]
    reg = await client.get(
        f"/api/registries/{encode_path(str(registry_id))}",
    )
    return _compact_registry(reg)

def _compact_dhi_item(item: Any) -> Any:
    """Keep essential Docker Hardened Image catalog fields and trim verbose UI metadata."""
    if not isinstance(item, dict):
        return item
    desc = item.get("description")
    if isinstance(desc, str) and len(desc) > _DHI_DESC_MAX_CHARS:
        desc = desc[:_DHI_DESC_MAX_CHARS].rstrip() + "..."
    compact: dict[str, Any] = {
        "repo": item.get("repo"),
        "name": item.get("name"),
        "description": desc,
        "pullCount": item.get("pullCount"),
        "architectures": item.get("architectures"),
        "categories": item.get("categories"),
        "facets": item.get("facets"),
    }
    return strip_nulls(compact)


async def browse_dhi_catalog(
    registry_id: StrictInt,
    ctx: Context = None,
    query: str | None = None,
    category: str | None = None,
    offset: StrictInt = 0,
    limit: StrictInt = 20,
    compact: bool = True,
) -> dict:
    """Browse the Docker Hardened Images (dhi.io) catalog with token-optimized defaults (Dockhand v1.0.62+).

    Requires a configured dhi.io registry ID (from list_registries).

    Args:
        registry_id: ID of a configured dhi.io registry.
        ctx: FastMCP Context.
        query: Optional free-text filter on image name.
        category: Optional catalog category filter (e.g. 'Security', from list_dhi_categories).
        offset: Zero-based pagination offset (default: 0).
        limit: Number of results to return (default: 20, max: 100).
        compact: If True (default), strips logoUrl/rawPullCount/tools and truncates long descriptions.
    """
    if isinstance(registry_id, bool) or not isinstance(registry_id, int) or registry_id < 1:
        raise ValueError(f"Invalid 'registry_id' value {registry_id!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 1
        or limit > _MAX_DHI_CATALOG_LIMIT
    ):
        raise ValueError(
            f"Invalid 'limit' value {limit!r}: must be an integer between 1 and {_MAX_DHI_CATALOG_LIMIT}."
        )

    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict[str, Any] = {
        "registry": registry_id,
        "from": offset,
        "size": limit,
    }
    if query is not None and query.strip():
        params["query"] = query.strip()
    if category is not None and category.strip():
        params["category"] = category.strip()

    data = await client.get("/api/registry/dhi/catalog", params=params)
    if compact and isinstance(data, dict) and isinstance(data.get("results"), list):
        data = dict(data)
        data["results"] = [_compact_dhi_item(item) for item in data["results"]]
    return data


async def list_dhi_categories(ctx: Context = None) -> dict:
    """List available Docker Hardened Images (dhi.io) catalog categories (Dockhand v1.0.62+)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/registry/dhi/categories")


async def get_dhi_image_details(
    registry_id: StrictInt,
    repo: str,
    tag: str,
    ctx: Context = None,
) -> dict:
    """Get supply-chain attestation details (CVEs, VEX, SBOM, SLSA level, scans) for a Docker Hardened Image tag (Dockhand v1.0.62+).

    Args:
        registry_id: ID of a configured dhi.io registry.
        repo: Bare dhi.io repository name (e.g. 'python', 'nginx').
        tag: Image tag (e.g. '3.13', 'latest').
        ctx: FastMCP Context.
    """
    if isinstance(registry_id, bool) or not isinstance(registry_id, int) or registry_id < 1:
        raise ValueError(f"Invalid 'registry_id' value {registry_id!r}: must be a positive integer.")
    if not isinstance(repo, str) or not repo.strip():
        raise ValueError("'repo' must be a non-empty string.")
    if not isinstance(tag, str) or not tag.strip():
        raise ValueError("'tag' must be a non-empty string.")

    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get(
        "/api/registry/dhi/included",
        params={"registry": registry_id, "repo": repo.strip(), "tag": tag.strip()},
    )


async def search_registry(
    term: str,
    ctx: Context = None,
    registry_id: StrictInt | None = None,
    limit: StrictInt = 20,
) -> dict | list:
    """Search for images by name in Docker Hub or a configured private registry (default limit 20, max 100)."""
    if not isinstance(term, str) or not term.strip():
        raise ValueError("'term' must be a non-empty string.")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > _MAX_DHI_CATALOG_LIMIT:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be between 1 and {_MAX_DHI_CATALOG_LIMIT}.")
    params: dict[str, Any] = {"term": term.strip(), "limit": limit}
    if registry_id is not None:
        params["registry"] = registry_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/registry/search", params=params)


async def list_registry_catalog(
    registry_id: StrictInt,
    ctx: Context = None,
    last: str | None = None,
) -> dict | list:
    """List repositories in a private registry's V2 catalog (with optional cursor pagination via 'last')."""
    if isinstance(registry_id, bool) or not isinstance(registry_id, int) or registry_id < 1:
        raise ValueError(f"Invalid 'registry_id' value {registry_id!r}: must be a positive integer.")
    params: dict[str, Any] = {"registry": registry_id}
    if last is not None and last.strip():
        params["last"] = last.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/registry/catalog", params=params)


async def list_registry_tags(
    image: str,
    ctx: Context = None,
    registry_id: StrictInt | None = None,
    page: StrictInt = 1,
    page_size: StrictInt = 25,
) -> dict | list:
    """List tags for an image on Docker Hub or a configured registry (default page_size 25, max 100)."""
    if not isinstance(image, str) or not image.strip():
        raise ValueError("'image' must be a non-empty string.")
    if isinstance(page, bool) or not isinstance(page, int) or page < 1:
        raise ValueError(f"Invalid 'page' value {page!r}: must be >= 1.")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size < 1 or page_size > _MAX_DHI_CATALOG_LIMIT:
        raise ValueError(f"Invalid 'page_size' value {page_size!r}: must be between 1 and {_MAX_DHI_CATALOG_LIMIT}.")
    params: dict[str, Any] = {"image": image.strip(), "page": page, "pageSize": page_size}
    if registry_id is not None:
        params["registry"] = registry_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/registry/tags", params=params)


async def get_registry_tag_info(
    image: str,
    tag: str,
    ctx: Context = None,
    registry_id: StrictInt | None = None,
) -> dict:
    """Resolve compressed size and creation date for a single registry image tag from its manifest."""
    if not isinstance(image, str) or not image.strip():
        raise ValueError("'image' must be a non-empty string.")
    if not isinstance(tag, str) or not tag.strip():
        raise ValueError("'tag' must be a non-empty string.")
    params: dict[str, Any] = {"image": image.strip(), "tag": tag.strip()}
    if registry_id is not None:
        params["registry"] = registry_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/registry/tag-info", params=params)


async def delete_registry_image(
    registry_id: StrictInt,
    image: str,
    tag: str,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Delete a tagged image from a private registry by resolving and deleting its manifest digest."""
    if isinstance(registry_id, bool) or not isinstance(registry_id, int) or registry_id < 1:
        raise ValueError(f"Invalid 'registry_id' value {registry_id!r}: must be a positive integer.")
    if not isinstance(image, str) or not image.strip():
        raise ValueError("'image' must be a non-empty string.")
    if not isinstance(tag, str) or not tag.strip():
        raise ValueError("'tag' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(
        "/api/registry/image",
        params={"registry": registry_id, "image": image.strip(), "tag": tag.strip()},
    )


def register_registry_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_registries)
    mcp.add_tool(get_registry)
    mcp.add_tool(create_registry)
    mcp.add_tool(update_registry)
    mcp.add_tool(delete_registry)
    mcp.add_tool(test_registry)
    mcp.add_tool(browse_dhi_catalog)
    mcp.add_tool(list_dhi_categories)
    mcp.add_tool(get_dhi_image_details)
    mcp.add_tool(search_registry)
    mcp.add_tool(list_registry_catalog)
    mcp.add_tool(list_registry_tags)
    mcp.add_tool(get_registry_tag_info)
    mcp.add_tool(delete_registry_image)
