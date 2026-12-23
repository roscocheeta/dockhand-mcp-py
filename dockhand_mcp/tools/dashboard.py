"""
Dashboard and overview tools.
"""

from mcp.server.fastmcp import Context, FastMCP

from dockhand_mcp.utils import get_client, validate_positive_int

_MAX_ACTIVITY_LIMIT = 500


async def get_dashboard(environment_id: int | None = None, ctx: Context | None = None) -> dict:
    """Get high-level dashboard metrics (e.g. container counts, image sizes)."""
    client = get_client(ctx)
    params = {}
    if environment_id is not None:
        params["env"] = environment_id
    return await client.get("/api/dashboard/stats", params=params)

async def get_activity(limit: int = 50, ctx: Context | None = None) -> list:
    """Get recent activity events across all environments."""
    limit = validate_positive_int(limit, "limit", max_value=_MAX_ACTIVITY_LIMIT)
    client = get_client(ctx)
    return await client.get("/api/activity", params={"limit": limit})

def register_dashboard_tools(mcp: FastMCP) -> None:
    mcp.add_tool(get_dashboard)
    mcp.add_tool(get_activity)
