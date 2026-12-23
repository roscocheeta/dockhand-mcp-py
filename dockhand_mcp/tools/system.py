"""
System, meta, and health tools.
"""

from mcp.server.fastmcp import Context, FastMCP
from pydantic import StrictInt

from dockhand_mcp.utils import (
    encode_path,
    parse_memory_bytes,
    redact_env_text,
    redact_sensitive_dict,
    truncate_utf8_bytes,
    validate_positive_int,
)

_MAX_SELF_UPDATE_LOG_BYTES = 65_536
_MAX_CHANGELOG_LINES = 500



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
    """Get the Dockhand version changelog. Truncated to max_lines (default 50, max 500) to save tokens."""
    max_lines = validate_positive_int(max_lines, "max_lines", max_value=_MAX_CHANGELOG_LINES)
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
    """⚠️ DESTRUCTIVE: Prune all unused Docker resources (containers, networks, images, volumes)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/prune/all", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_containers(environment_id: int | None = None, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Prune unused Docker containers."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/prune/containers", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_images(environment_id: int | None = None, ctx: Context = None, dangling: bool = True) -> dict:
    """⚠️ DESTRUCTIVE: Prune unused Docker images.

    Args:
        environment_id: Target environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        dangling: When True (default), prune only dangling images. Pass dangling=False to prune all unused images.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict = {
        "env": await client.resolve_environment_id(environment_id),
        "dangling": "true" if dangling else "false",
    }
    return await client.post("/api/prune/images", params=params)

async def prune_networks(environment_id: int | None = None, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Prune unused Docker networks."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/prune/networks", params={"env": await client.resolve_environment_id(environment_id)})

async def prune_volumes(environment_id: int | None = None, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Prune unused Docker volumes."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/prune/volumes", params={"env": await client.resolve_environment_id(environment_id)})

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


async def get_system_disk_usage(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict | None:
    """Return Docker disk usage (df) breakdown for an environment (or null when disabled/unavailable)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.get("/api/system/disk", params={"env": env_id})


async def check_self_update(ctx: Context = None) -> dict:
    """Check whether a newer Dockhand server image is available."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/self-update/check")


async def trigger_self_update(
    new_image: str | None = None,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Pull a new Dockhand image and hand off to an updater sidecar that replaces the running Dockhand container."""
    body: dict = {}
    if new_image is not None and new_image.strip():
        body["newImage"] = new_image.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/self-update", json=body)


async def get_self_update_progress(
    update_id: str,
    ctx: Context = None,
    max_log_bytes: StrictInt = 16384,
) -> dict:
    """Poll a Dockhand self-update sidecar container's logs and exit state (logs truncated to max_log_bytes)."""
    if not isinstance(update_id, str) or not update_id.strip():
        raise ValueError("'update_id' must be a non-empty string.")
    if (
        isinstance(max_log_bytes, bool)
        or not isinstance(max_log_bytes, int)
        or max_log_bytes < 1
        or max_log_bytes > _MAX_SELF_UPDATE_LOG_BYTES
    ):
        raise ValueError(
            f"Invalid 'max_log_bytes' value {max_log_bytes!r}: must be an integer between 1 and {_MAX_SELF_UPDATE_LOG_BYTES}."
        )
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/self-update/progress", params={"id": update_id.strip()})
    if isinstance(data, dict):
        data = dict(data)
        for key in ("logs", "output"):
            val = data.get(key)
            if isinstance(val, str):
                cleaned = redact_env_text(val) or ""
                cleaned, was_truncated = truncate_utf8_bytes(cleaned, max_log_bytes)
                if was_truncated:
                    cleaned = cleaned + f"\n... [TRUNCATED AT {max_log_bytes} BYTES]"
                    data["truncated"] = True
                data[key] = cleaned
    return data


async def get_dependencies(ctx: Context = None) -> list | dict:
    """Return the list of Dockhand's dependencies and external tool images (grype, trivy)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/dependencies")


async def get_exposure_status(ctx: Context = None) -> dict:
    """Check whether Dockhand is exposed beyond localhost with authentication disabled and Docker socket writable."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/exposure-status")


async def dismiss_exposure_warning(ctx: Context = None) -> dict:
    """Dismiss the unsecured-exposure warning on the Dockhand instance."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/exposure-status")


async def get_job(job_id: str, ctx: Context = None) -> dict:
    """Poll the status, accumulated output lines, and result of a Dockhand background job by job ID."""
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("'job_id' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/jobs/{encode_path(job_id.strip())}")
    return redact_sensitive_dict(data)


def register_system_tools(mcp: FastMCP) -> None:
    mcp.add_tool(get_server_info)
    mcp.add_tool(get_host_info)
    mcp.add_tool(health_check)
    mcp.add_tool(get_job)
    mcp.add_tool(get_changelog)
    mcp.add_tool(get_system_disk_usage)
    mcp.add_tool(get_dependencies)
    mcp.add_tool(get_exposure_status)
    mcp.add_tool(dismiss_exposure_warning)
    mcp.add_tool(check_self_update)
    mcp.add_tool(trigger_self_update)
    mcp.add_tool(get_self_update_progress)
    mcp.add_tool(prune_all)
    mcp.add_tool(prune_containers)
    mcp.add_tool(prune_images)
    mcp.add_tool(prune_networks)
    mcp.add_tool(prune_volumes)
    mcp.add_tool(prune_build_cache)
