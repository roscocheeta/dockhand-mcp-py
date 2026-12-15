"""
Environment (Docker Host) management tools.
"""

from mcp.server.fastmcp import FastMCP, Context
from pydantic import StrictInt
from dockhand_mcp.utils import encode_path, parse_memory_bytes, redact_sensitive_dict


ENVIRONMENT_CREDENTIAL_FIELDS = {"hawserToken", "tlsKey"}
_VALID_BUILD_CACHE_PRUNE_MODES = frozenset({"dangling", "all"})


def _strip_environment_credentials(env: dict) -> dict:
    """Strip sensitive fields from an environment payload."""
    if not isinstance(env, dict):
        return env
    stripped = {k: v for k, v in env.items() if k not in ENVIRONMENT_CREDENTIAL_FIELDS}
    return redact_sensitive_dict(stripped)



async def list_environments(ctx: Context = None) -> dict:
    """List all Dockhand environments (Docker hosts)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    envs = await client.get("/api/environments")
    if isinstance(envs, list):
        return {"environments": [_strip_environment_credentials(e) for e in envs]}
    return {"environments": envs}

async def get_environment(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Get details for a specific environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    env = await client.get(f"/api/environments/{encode_path(str(resolved_id))}")
    return _strip_environment_credentials(env)

async def create_environment(
    name: str,
    connection_type: str,
    ctx: Context = None,
    host: str | None = None,
    port: int | None = None,
    protocol: str = "http",
    socket_path: str = "/var/run/docker.sock",
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_skip_verify: bool = False,
    hawser_token: str | None = None,
    icon: str = "globe",
    labels: list[str] | None = None,
    collect_activity: bool = True,
    collect_metrics: bool = True,
) -> dict:
    """
    Create a new Docker environment in Dockhand.
    connection_type can be 'socket', 'direct', 'hawser-standard', or 'hawser-edge'.
    ⚠️ SECURITY WARNING: Passing tls_key or hawser_token exposes secrets in plain text within your chat history.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {
        "name": name, 
        "connectionType": connection_type,
        "protocol": protocol,
        "socketPath": socket_path,
        "tlsSkipVerify": tls_skip_verify,
        "icon": icon,
        "collectActivity": collect_activity,
        "collectMetrics": collect_metrics,
    }
    
    if host:
        body["host"] = host
    if port is not None:
        body["port"] = port
    if tls_ca:
        body["tlsCa"] = tls_ca
    if tls_cert:
        body["tlsCert"] = tls_cert
    if tls_key:
        body["tlsKey"] = tls_key
    if hawser_token:
        body["hawserToken"] = hawser_token
    if labels is not None:
        body["labels"] = labels
            
    env = await client.post("/api/environments", json=body)
    return _strip_environment_credentials(env)

async def update_environment(
    environment_id: int,
    ctx: Context = None,
    name: str | None = None,
    connection_type: str | None = None,
    host: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    socket_path: str | None = None,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_skip_verify: bool | None = None,
    hawser_token: str | None = None,
    icon: str | None = None,
    labels: list[str] | None = None,
    collect_activity: bool | None = None,
    collect_metrics: bool | None = None,
) -> dict:
    """
    Update fields on an existing environment.
    ⚠️ SECURITY WARNING: Passing tls_key or hawser_token exposes secrets in plain text within your chat history.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {}
    if name is not None:
        body["name"] = name
    if connection_type is not None:
        body["connectionType"] = connection_type
    if host is not None:
        body["host"] = host
    if port is not None:
        body["port"] = port
    if protocol is not None:
        body["protocol"] = protocol
    if socket_path is not None:
        body["socketPath"] = socket_path
    if tls_ca is not None:
        body["tlsCa"] = tls_ca
    if tls_cert is not None:
        body["tlsCert"] = tls_cert
    if tls_key is not None:
        body["tlsKey"] = tls_key
    if tls_skip_verify is not None:
        body["tlsSkipVerify"] = tls_skip_verify
    if hawser_token is not None:
        body["hawserToken"] = hawser_token
    if icon is not None:
        body["icon"] = icon
    if labels is not None:
        body["labels"] = labels
    if collect_activity is not None:
        body["collectActivity"] = collect_activity
    if collect_metrics is not None:
        body["collectMetrics"] = collect_metrics
        
    env = await client.put(f"/api/environments/{encode_path(str(environment_id))}", json=body)
    return _strip_environment_credentials(env)

async def delete_environment(environment_id: int, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete an environment from Dockhand. (Does not delete the actual host)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/environments/{encode_path(str(environment_id))}")

async def test_environment(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Test the connection to an existing environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.post(f"/api/environments/{encode_path(str(resolved_id))}/test")

async def get_environment_update_check_settings(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Get the automatic container-image update-check schedule and minimum release age settings for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/update-check")

async def update_environment_update_check_settings(
    environment_id: int,
    ctx: Context = None,
    enabled: bool | None = None,
    cron: str | None = None,
    auto_update: bool | None = None,
    vulnerability_criteria: str | None = None,
    minimum_release_age_hours: int | None = None,
    minimum_release_age_override: bool | None = None,
) -> dict:
    """Save the automatic image update-check schedule and minimum release age settings for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict = {}
    if enabled is not None:
        body["enabled"] = enabled
    if cron is not None:
        body["cron"] = cron
    if auto_update is not None:
        body["autoUpdate"] = auto_update
    if vulnerability_criteria is not None:
        body["vulnerabilityCriteria"] = vulnerability_criteria
    if minimum_release_age_hours is not None:
        body["minimumReleaseAgeHours"] = minimum_release_age_hours
    if minimum_release_age_override is not None:
        body["minimumReleaseAgeOverride"] = minimum_release_age_override
    return await client.post(f"/api/environments/{encode_path(str(environment_id))}/update-check", json=body)

async def get_environment_report(
    ctx: Context = None,
    environment_id: int | None = None,
    format: str = "json",
) -> dict | str:
    """Export an environment state report (inventory, vulnerability counts, scan coverage) as json or csv."""
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict = {"format": format}
    if environment_id is not None:
        params["env"] = environment_id
    return await client.get("/api/environments/report", params=params)

async def get_environment_report_settings(environment_id: int | None = None, ctx: Context = None) -> dict:
    """Get the scheduled state report configuration for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/report")

async def update_environment_report_settings(
    environment_id: int,
    ctx: Context = None,
    enabled: bool | None = None,
    cron: str | None = None,
    format: str | None = None,
    notification_id: int | None = None,
) -> dict:
    """Save the scheduled state report configuration for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict = {}
    if enabled is not None:
        body["enabled"] = enabled
    if cron is not None:
        body["cron"] = cron
    if format is not None:
        body["format"] = format
    if notification_id is not None:
        body["notificationId"] = notification_id
    return await client.post(f"/api/environments/{encode_path(str(environment_id))}/report", json=body)

async def get_environment_build_cache_prune_settings(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """Get the automatic Docker build-cache-prune schedule settings for an environment (Dockhand v1.0.60+)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/build-cache-prune")

async def update_environment_build_cache_prune_settings(
    environment_id: int | None = None,
    ctx: Context = None,
    enabled: bool | None = None,
    cron_expression: str | None = None,
    prune_mode: str | None = None,
    until: str | None = None,
    reserved_space: StrictInt | str | None = None,
) -> dict:
    """Save the automatic Docker build-cache-prune schedule for an environment (Dockhand v1.0.60+).

    Args:
        environment_id: Environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        enabled: Enable or disable the scheduled build cache prune.
        cron_expression: 5-field cron expression (e.g. '0 3 * * 0' for 3 AM Sunday).
        prune_mode: Either 'dangling' (default) or 'all'.
        until: Optional age filter (e.g. '336h', '24h'). Pass '' to clear a saved filter.
        reserved_space: Optional cache size to keep, as bytes (> 0) or size string (e.g. '2g', '512m').
                        Pass 0 or '' to clear a saved limit.
    """
    updates: dict = {}
    clear_keys: set[str] = set()
    if enabled is not None:
        updates["enabled"] = enabled
    if cron_expression is not None:
        updates["cronExpression"] = cron_expression
    if prune_mode is not None:
        mode = prune_mode.strip().lower()
        if mode not in _VALID_BUILD_CACHE_PRUNE_MODES:
            raise ValueError(
                f"Invalid prune_mode {prune_mode!r}; expected one of {sorted(_VALID_BUILD_CACHE_PRUNE_MODES)}."
            )
        updates["pruneMode"] = mode
    if until is not None:
        cleaned_until = until.strip()
        if cleaned_until:
            updates["until"] = cleaned_until
        else:
            clear_keys.add("until")
    if reserved_space is not None:
        if (
            isinstance(reserved_space, int)
            and not isinstance(reserved_space, bool)
            and reserved_space == 0
        ) or (isinstance(reserved_space, str) and not reserved_space.strip()):
            clear_keys.add("reservedSpace")
        else:
            updates["reservedSpace"] = parse_memory_bytes(reserved_space, allow_zero=False)

    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    path = f"/api/environments/{encode_path(str(resolved_id))}/build-cache-prune"
    existing_resp = await client.get(path)
    existing = existing_resp.get("settings", {}) if isinstance(existing_resp, dict) else {}
    body = {
        k: v
        for k, v in existing.items()
        if k in ("enabled", "cronExpression", "pruneMode", "until", "reservedSpace")
        and k not in clear_keys
    }
    body.update(updates)
    return await client.post(path, json=body)

async def trigger_environment_build_cache_prune(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Immediately trigger a build cache prune for an environment using its saved schedule settings (Dockhand v1.0.60+)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.put(f"/api/environments/{encode_path(str(resolved_id))}/build-cache-prune")

def register_environment_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_environments)
    mcp.add_tool(get_environment)
    mcp.add_tool(create_environment)
    mcp.add_tool(update_environment)
    mcp.add_tool(delete_environment)
    mcp.add_tool(test_environment)
    mcp.add_tool(get_environment_update_check_settings)
    mcp.add_tool(update_environment_update_check_settings)
    mcp.add_tool(get_environment_report)
    mcp.add_tool(get_environment_report_settings)
    mcp.add_tool(update_environment_report_settings)
    mcp.add_tool(get_environment_build_cache_prune_settings)
    mcp.add_tool(update_environment_build_cache_prune_settings)
    mcp.add_tool(trigger_environment_build_cache_prune)
