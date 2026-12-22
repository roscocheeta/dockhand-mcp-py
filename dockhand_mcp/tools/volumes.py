"""
Volume management tools.
"""

import fnmatch
from typing import Any
from mcp.server.fastmcp import FastMCP, Context
from pydantic import StrictInt
from dockhand_mcp.utils import encode_path, paginate_items, redact_env_text, strip_nulls, truncate_utf8_bytes

_DEFAULT_VOLUME_FILE_MAX_BYTES = 32_768
_MAX_VOLUME_FILE_BYTES = 262_144
_SENSITIVE_VOL_EXTS = (".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties")


def _compact_volume(v: dict) -> dict:
    """Keep only essential fields for token efficiency."""
    return {
        "Name": v.get("Name") or v.get("name"),
        "Driver": v.get("Driver") or v.get("driver"),
        "Mountpoint": v.get("Mountpoint") or v.get("mountpoint")
    }


async def list_volumes(
    environment_id: int | None = None,
    ctx: Context = None,
    search: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> list | dict:
    """List all Docker volumes in an environment.

    Args:
        environment_id: Environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        search: Optional volume name wildcard filter ('*' and '?').
        limit: Optional maximum number of items to return (returns pagination envelope when set).
        offset: Zero-based starting offset for pagination (default 0).
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    volumes = await client.get("/api/volumes", params={"env": await client.resolve_environment_id(environment_id)})
    if isinstance(volumes, dict) and "Volumes" in volumes:
        vol_list = volumes["Volumes"]
        if vol_list is None:
            vol_list = []
        if isinstance(vol_list, list):
            items = [_compact_volume(v) for v in vol_list]
            if search:
                pat = search.strip().lower()
                items = [v for v in items if fnmatch.fnmatchcase((v.get("Name") or "").lower(), pat)]
            items.sort(key=lambda v: (v.get("Name") or "").lower())
            paginated = paginate_items(items, limit=limit, offset=offset)
            if isinstance(paginated, dict):
                return paginated
            volumes["Volumes"] = paginated
        return volumes
    elif isinstance(volumes, list):
        items = [_compact_volume(v) for v in volumes]
        if search:
            pat = search.strip().lower()
            items = [v for v in items if fnmatch.fnmatchcase((v.get("Name") or "").lower(), pat)]
        items.sort(key=lambda v: (v.get("Name") or "").lower())
        return paginate_items(items, limit=limit, offset=offset)
    return volumes

async def inspect_volume(volume_name: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """Inspect a specific Docker volume."""
    if isinstance(volume_name, int):
        environment_id, volume_name, ctx = volume_name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        f"/api/volumes/{encode_path(volume_name)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )
    return strip_nulls(data)

async def delete_volume(volume_name: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a Docker volume. All data stored in this volume will be permanently lost."""
    if isinstance(volume_name, int):
        environment_id, volume_name, ctx = volume_name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(
        f"/api/volumes/{encode_path(volume_name)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )

async def get_volume(volume_name: str, ctx: Context = None, environment_id: int | None = None) -> dict:
    """Get details for a specific Docker volume."""
    if isinstance(volume_name, int):
        environment_id, volume_name, ctx = volume_name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        f"/api/volumes/{encode_path(volume_name)}", 
        params={"env": await client.resolve_environment_id(environment_id)}
    )
    return strip_nulls(data)

async def create_volume(
    name: str,
    ctx: Context = None,
    environment_id: int | None = None,
    driver: str = "local",
    driver_opts: dict | None = None,
    labels: dict | None = None,
) -> dict:
    """Create a new Docker volume.

    Args:
        name: Name of the new volume.
        ctx: FastMCP Context.
        environment_id: Environment ID where the volume will be created (optional; defaults to active environment).
        driver: Volume driver to use (default: 'local').
        driver_opts: Volume driver options as key-value pairs (e.g. for NFS mounts).
        labels: User-defined labels for organizing volumes.
    """
    if isinstance(name, int):
        environment_id, name, ctx = name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {
        "name": name,
        "driver": driver
    }
    if driver_opts is not None:
        body["driverOpts"] = driver_opts
    if labels is not None:
        body["labels"] = labels
        
    return await client.post("/api/volumes", json=body, params={"env": await client.resolve_environment_id(environment_id)})

async def browse_volume(
    name: str,
    ctx: Context = None,
    environment_id: int | None = None,
    path: str = "/",
    limit: StrictInt = 100,
    offset: StrictInt = 0,
) -> list | dict:
    """Browse a directory inside a Docker volume via Dockhand's cached helper container (paginated, default limit 100)."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    data = await client.get(
        f"/api/volumes/{encode_path(name.strip())}/browse",
        params={"env": env_id, "path": path or "/"},
    )
    if isinstance(data, list):
        return paginate_items(data, limit=limit, offset=offset)
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        out = dict(data)
        paged = paginate_items(data["entries"], limit=limit, offset=offset)
        out["entries"] = paged["items"]
        out["total"] = paged["total"]
        out["offset"] = paged["offset"]
        out["limit"] = paged["limit"]
        out["hasMore"] = paged["hasMore"]
        return out
    return data


async def get_volume_file_content(
    name: str,
    path: str,
    ctx: Context = None,
    environment_id: int | None = None,
    max_bytes: StrictInt = _DEFAULT_VOLUME_FILE_MAX_BYTES,
) -> dict:
    """Read a single file inside a Docker volume with byte bounds and automatic secret redaction for env/config files."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("'path' must be a non-empty string.")
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes < 1
        or max_bytes > _MAX_VOLUME_FILE_BYTES
    ):
        raise ValueError(
            f"Invalid 'max_bytes' value {max_bytes!r}: must be an integer between 1 and {_MAX_VOLUME_FILE_BYTES}."
        )
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    cleaned_path = path.strip()
    data = await client.get(
        f"/api/volumes/{encode_path(name.strip())}/browse/content",
        params={"env": env_id, "path": cleaned_path},
    )
    content = data.get("content", "") if isinstance(data, dict) else (data or "")
    content_str = str(content)
    lower_path = cleaned_path.lower()
    if lower_path.endswith(_SENSITIVE_VOL_EXTS) or "/.env" in lower_path or lower_path == ".env":
        content_str = redact_env_text(content_str) or ""
    content_str, truncated = truncate_utf8_bytes(content_str, max_bytes)
    result: dict[str, Any] = {
        "path": cleaned_path,
        "truncated": truncated,
        "content": content_str,
    }
    if truncated:
        result["maxBytes"] = max_bytes
    return result


async def release_volume_browser(
    name: str,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Release the cached helper container used to browse a Docker volume."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/volumes/{encode_path(name.strip())}/browse/release",
        params={"env": env_id},
    )


async def clone_volume(
    name: str,
    new_name: str,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Clone a Docker volume into a new named volume, preserving driver, options, and labels."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    if not isinstance(new_name, str) or not new_name.strip():
        raise ValueError("'new_name' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/volumes/{encode_path(name.strip())}/clone",
        json={"name": new_name.strip()},
        params={"env": env_id},
    )


def register_volume_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_volumes)
    mcp.add_tool(get_volume)
    mcp.add_tool(inspect_volume)
    mcp.add_tool(create_volume)
    mcp.add_tool(delete_volume)
    mcp.add_tool(browse_volume)
    mcp.add_tool(get_volume_file_content)
    mcp.add_tool(release_volume_browser)
    mcp.add_tool(clone_volume)
