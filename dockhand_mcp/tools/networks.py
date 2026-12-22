"""
Network management tools.
"""

from typing import Any
from mcp.server.fastmcp import FastMCP, Context
from dockhand_mcp.utils import encode_path, paginate_items, safe_glob_match, strip_nulls, truncate_id


def _compact_network(n: dict) -> dict:
    """Keep only essential fields for token efficiency."""
    return {
        "Id": truncate_id(n.get("Id") or n.get("id")),
        "Name": n.get("Name") or n.get("name"),
        "Driver": n.get("Driver") or n.get("driver"),
        "Scope": n.get("Scope") or n.get("scope")
    }


async def list_networks(
    environment_id: int | None = None,
    ctx: Context = None,
    search: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> list | dict:
    """List all Docker networks in an environment.

    Args:
        environment_id: Environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        search: Optional network name or ID wildcard filter ('*' and '?').
        limit: Optional maximum number of items to return (returns pagination envelope when set).
        offset: Zero-based starting offset for pagination (default 0).
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    networks = await client.get("/api/networks", params={"env": await client.resolve_environment_id(environment_id)})
    if isinstance(networks, list):
        ordered = sorted(networks, key=lambda n: str(n.get("Id") or n.get("id") or ""))
        if search:
            pat = search.strip().lower()
            ordered = [
                n for n in ordered
                if safe_glob_match(str(n.get("Name") or n.get("name") or "").lower(), pat)
                or safe_glob_match(str(n.get("Id") or n.get("id") or "").lower(), pat)
                or safe_glob_match(str(truncate_id(n.get("Id") or n.get("id")) or "").lower(), pat)
            ]
        items = [_compact_network(n) for n in ordered]
        return paginate_items(items, limit=limit, offset=offset)
    return networks

async def inspect_network(network_id: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """Inspect a specific Docker network."""
    if isinstance(network_id, int) and not isinstance(network_id, bool):
        environment_id, network_id, ctx = network_id, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        f"/api/networks/{encode_path(network_id)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )
    return strip_nulls(data)

async def delete_network(network_id: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a Docker network. Connected containers will lose connectivity."""
    if isinstance(network_id, int):
        environment_id, network_id, ctx = network_id, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(
        f"/api/networks/{encode_path(network_id)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )

async def create_network(
    name: str,
    ctx: Context = None,
    environment_id: int | None = None,
    driver: str = "bridge",
    options: dict | None = None,
    labels: dict | None = None,
    ipam: dict | None = None,
    internal: bool = False,
    attachable: bool = False,
) -> dict:
    """Create a new Docker network.

    Args:
        name: Name of the new network.
        ctx: FastMCP Context.
        environment_id: Environment ID where the network will be created (optional; defaults to active environment).
        driver: Network driver to use (default: 'bridge').
        options: Network driver options as key-value dict.
        labels: User-defined labels for organizing networks.
        ipam: IP Address Management configuration (IPAM).
        internal: Restrict external access to the network (default: False).
        attachable: Allow manual container attachment (default: False).
    """
    if isinstance(name, int):
        environment_id, name, ctx = name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {
        "name": name,
        "driver": driver,
        "internal": internal,
        "attachable": attachable
    }
    if options is not None:
        body["options"] = options
    if labels is not None:
        body["labels"] = labels
    if ipam is not None:
        body["ipam"] = ipam
        
    return await client.post("/api/networks", json=body, params={"env": await client.resolve_environment_id(environment_id)})

async def get_network(network_id: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """Get details for a specific Docker network."""
    if isinstance(network_id, int):
        environment_id, network_id, ctx = network_id, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        f"/api/networks/{encode_path(network_id)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )
    return strip_nulls(data)

async def connect_container_to_network(
    network_id: str,
    container_id: str,
    ctx: Context = None,
    environment_id: int | None = None,
    container_name: str | None = None,
) -> dict:
    """Connect a container to a Docker network."""
    if not isinstance(network_id, str) or not network_id.strip():
        raise ValueError("'network_id' must be a non-empty string.")
    if not isinstance(container_id, str) or not container_id.strip():
        raise ValueError("'container_id' must be a non-empty string.")
    body: dict[str, str] = {"containerId": container_id.strip()}
    if container_name is not None and container_name.strip():
        body["containerName"] = container_name.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/networks/{encode_path(network_id.strip())}/connect",
        json=body,
        params={"env": env_id},
    )


async def disconnect_container_from_network(
    network_id: str,
    container_id: str,
    ctx: Context = None,
    environment_id: int | None = None,
    container_name: str | None = None,
    force: bool = False,
) -> dict:
    """⚠️ DESTRUCTIVE: Disconnect a container from a Docker network (optionally forcing disconnect)."""
    if not isinstance(network_id, str) or not network_id.strip():
        raise ValueError("'network_id' must be a non-empty string.")
    if not isinstance(container_id, str) or not container_id.strip():
        raise ValueError("'container_id' must be a non-empty string.")
    body: dict = {"containerId": container_id.strip(), "force": force}
    if container_name is not None and container_name.strip():
        body["containerName"] = container_name.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/networks/{encode_path(network_id.strip())}/disconnect",
        json=body,
        params={"env": env_id},
    )


def register_network_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_networks)
    mcp.add_tool(get_network)
    mcp.add_tool(inspect_network)
    mcp.add_tool(create_network)
    mcp.add_tool(delete_network)
    mcp.add_tool(connect_container_to_network)
    mcp.add_tool(disconnect_container_from_network)
