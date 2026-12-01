"""
System, meta, and health tools.
"""

from mcp.server.fastmcp import FastMCP, Context
from dockhand_mcp.utils import parse_memory_bytes



async def get_server_info(ctx: Context = None) -> dict:
    """Get system info about the Dockhand instance."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/system")
    
async def get_host_info(ctx: Context = None) -> dict:
    """Get OS/host info of the Dockhand server."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/host")

async def health_check(ctx: Context = None) -> dict:
    """
    Check the health status of the Dockhand server.
    Returns connectivity and server status information.
    Use this tool first to verify the Dockhand server is reachable.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.health_check()

async def get_changelog(ctx: Context = None, max_lines: int = 50) -> str:
    """Get the Dockhand version changelog. Truncated to max_lines (default 50) to save tokens."""
    client = ctx.request_context.lifespan_context["dockhand"]
    content = await client.get("/api/changelog")
    if content is None:
        return ""
    if isinstance(content, str):
        lines = content.splitlines()
        if len(lines) > max_lines:
            return "\n".join(lines[:max_lines]) + f"\n\n[...truncated at {max_lines} lines. Use max_lines parameter to see more.]"
    return content

async def prune_all(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Prune all unused Docker resources (containers, networks, images, volumes)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/system/prune/all", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_containers(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Prune unused Docker containers."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/system/prune/containers", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_images(environment_id: int | None = None, ctx: Context = None, dangling: bool = False) -> dict:
    """Prune unused Docker images.
    
    Args:
        dangling: If true, only prune dangling images (not tagged and not used). If false, prune all unused images.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict = {"env": await client.resolve_environment_id(environment_id)}
    if dangling:
        params["dangling"] = "true"
    return await client.post("/api/system/prune/images", params=params)

async def prune_networks(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Prune unused Docker networks."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/system/prune/networks", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_volumes(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Prune unused Docker volumes."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/system/prune/volumes", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_build_cache(
    environment_id: int | None = None,
    ctx: Context = None,
    all: bool = False,
    until: str | None = None,
    reserved_space: int | str | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Prune the Docker build cache (Dockhand v1.0.60+).

    Args:
        environment_id: Environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        all: When True, prune all unused build cache; otherwise only dangling cache (default: False).
        until: Optional age filter (e.g. '24h', '336h') to prune only cache older than this duration/timestamp.
        reserved_space: Optional amount of build cache to keep, as bytes (> 0) or size string (e.g. '2g', '512m').
    """
    params: dict = {}
    if all:
        params["all"] = "true"
    if until is not None and until.strip():
        params["until"] = until.strip()
    if reserved_space is not None:
        params["reserved-space"] = parse_memory_bytes(reserved_space, allow_zero=False)

    client = ctx.request_context.lifespan_context["dockhand"]
    params["env"] = await client.resolve_environment_id(environment_id)
    return await client.post_sse("/api/prune/build-cache", params=params)


def register_system_tools(mcp: FastMCP) -> None:
    mcp.add_tool(get_server_info)
    mcp.add_tool(get_host_info)
    mcp.add_tool(health_check)
    mcp.add_tool(get_changelog)
    mcp.add_tool(prune_all)
    mcp.add_tool(prune_containers)
    mcp.add_tool(prune_images)
    mcp.add_tool(prune_networks)
    mcp.add_tool(prune_volumes)
    mcp.add_tool(prune_build_cache)
