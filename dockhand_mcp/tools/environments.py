"""
Environment (Docker Host) management tools.
"""

from typing import Any

from mcp.server.fastmcp import Context, FastMCP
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
    if isinstance(envs, dict) and isinstance(envs.get("environments"), list):
        out = dict(envs)
        out["environments"] = [_strip_environment_credentials(e) for e in envs["environments"]]
        return redact_sensitive_dict(out)
    return {"environments": redact_sensitive_dict(envs)}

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
    body: dict[str, Any] = {}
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
    environment_id: int | None = None,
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
    resolved_id = await client.resolve_environment_id(environment_id)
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
    return await client.post(f"/api/environments/{encode_path(str(resolved_id))}/update-check", json=body)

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
    environment_id: int | None = None,
    ctx: Context = None,
    enabled: bool | None = None,
    cron: str | None = None,
    format: str | None = None,
    notification_id: int | None = None,
) -> dict:
    """Save the scheduled state report configuration for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    body: dict = {}
    if enabled is not None:
        body["enabled"] = enabled
    if cron is not None:
        body["cron"] = cron
    if format is not None:
        body["format"] = format
    if notification_id is not None:
        body["notificationId"] = notification_id
    return await client.post(f"/api/environments/{encode_path(str(resolved_id))}/report", json=body)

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

async def get_environment_image_prune_settings(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """Get the automatic Docker image-prune schedule settings for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/image-prune")


async def update_environment_image_prune_settings(
    environment_id: int | None = None,
    ctx: Context = None,
    enabled: bool | None = None,
    cron_expression: str | None = None,
    prune_mode: str | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Save the automatic Docker image-prune schedule for an environment (merges partial updates)."""
    updates: dict = {}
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
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    path = f"/api/environments/{encode_path(str(resolved_id))}/image-prune"
    existing_resp = await client.get(path)
    existing = existing_resp.get("settings", {}) if isinstance(existing_resp, dict) else {}
    body = {k: v for k, v in existing.items() if k in ("enabled", "cronExpression", "pruneMode")}
    body.update(updates)
    return await client.post(path, json=body)


async def trigger_environment_image_prune(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Immediately run an image prune for an environment using its saved schedule settings."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.put(f"/api/environments/{encode_path(str(resolved_id))}/image-prune")


async def get_environment_disk_warning(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """Get the disk-space warning thresholds for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/disk-warning")


async def update_environment_disk_warning(
    environment_id: int | None = None,
    ctx: Context = None,
    enabled: bool | None = None,
    mode: str | None = None,
    threshold: StrictInt | None = None,
    threshold_gb: StrictInt | None = None,
) -> dict:
    """Save the disk-space warning thresholds for an environment."""
    body: dict = {}
    if enabled is not None:
        body["enabled"] = enabled
    if mode is not None and mode.strip():
        body["mode"] = mode.strip().lower()
    if threshold is not None:
        if isinstance(threshold, bool) or threshold < 1 or threshold > 100:
            raise ValueError(f"Invalid 'threshold' value {threshold!r}: must be between 1 and 100.")
        body["threshold"] = threshold
    if threshold_gb is not None:
        if isinstance(threshold_gb, bool) or threshold_gb < 1:
            raise ValueError(f"Invalid 'threshold_gb' value {threshold_gb!r}: must be >= 1.")
        body["thresholdGb"] = threshold_gb
    if not body:
        raise ValueError("At least one disk warning field must be provided.")
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/environments/{encode_path(str(resolved_id))}/disk-warning",
        json=body,
    )


async def get_environment_timezone(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """Get the IANA timezone used for scheduling on an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/timezone")


async def update_environment_timezone(
    timezone: str,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Set the IANA timezone for an environment (e.g. 'Australia/Brisbane', 'UTC') and refresh its schedules."""
    if not isinstance(timezone, str) or not timezone.strip():
        raise ValueError("'timezone' must be a non-empty IANA timezone string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/environments/{encode_path(str(resolved_id))}/timezone",
        json={"timezone": timezone.strip()},
    )


async def get_environment_remote_stacks_dir(
    environment_id: int | None = None,
    ctx: Context = None,
) -> dict:
    """Get the per-environment remote stacks directory used to stage stack files onto a direct daemon."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.get(f"/api/environments/{encode_path(str(resolved_id))}/remote-stacks-dir")


async def update_environment_remote_stacks_dir(
    remote_stacks_dir: str,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Set (or clear with '') the per-environment remote stacks directory for a direct daemon."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/environments/{encode_path(str(resolved_id))}/remote-stacks-dir",
        json={"remoteStacksDir": remote_stacks_dir.strip()},
    )


async def list_environment_notifications(
    environment_id: int | None = None,
    ctx: Context = None,
) -> list | dict:
    """List notification channels attached to an environment (secrets redacted)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    data = await client.get(f"/api/environments/{encode_path(str(resolved_id))}/notifications")
    return redact_sensitive_dict(data)


async def attach_environment_notification(
    notification_id: StrictInt,
    ctx: Context = None,
    environment_id: int | None = None,
    enabled: bool = True,
    event_types: list[str] | None = None,
) -> dict:
    """Attach a notification channel to an environment."""
    if isinstance(notification_id, bool) or not isinstance(notification_id, int) or notification_id < 1:
        raise ValueError(f"Invalid 'notification_id' value {notification_id!r}: must be a positive integer.")
    body: dict = {"notificationId": notification_id, "enabled": enabled}
    if event_types is not None:
        body["eventTypes"] = event_types
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    res = await client.post(
        f"/api/environments/{encode_path(str(resolved_id))}/notifications",
        json=body,
    )
    return redact_sensitive_dict(res)


async def update_environment_notification(
    notification_id: StrictInt,
    ctx: Context = None,
    environment_id: int | None = None,
    enabled: bool | None = None,
    event_types: list[str] | None = None,
) -> dict:
    """Update an environment's notification-channel link (enabled state and/or event types)."""
    if isinstance(notification_id, bool) or not isinstance(notification_id, int) or notification_id < 1:
        raise ValueError(f"Invalid 'notification_id' value {notification_id!r}: must be a positive integer.")
    body: dict = {}
    if enabled is not None:
        body["enabled"] = enabled
    if event_types is not None:
        body["eventTypes"] = event_types
    if not body:
        raise ValueError("Provide 'enabled' and/or 'event_types' to update.")
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    res = await client.put(
        f"/api/environments/{encode_path(str(resolved_id))}/notifications/{encode_path(str(notification_id))}",
        json=body,
    )
    return redact_sensitive_dict(res)


async def delete_environment_notification(
    notification_id: StrictInt,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Remove a notification-channel link from an environment."""
    if isinstance(notification_id, bool) or not isinstance(notification_id, int) or notification_id < 1:
        raise ValueError(f"Invalid 'notification_id' value {notification_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_id = await client.resolve_environment_id(environment_id)
    return await client.delete(
        f"/api/environments/{encode_path(str(resolved_id))}/notifications/{encode_path(str(notification_id))}"
    )


async def get_hawser_status(ctx: Context = None) -> dict:
    """Report the Hawser Edge WebSocket endpoint status and list currently connected edge agents."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/hawser/connect")


async def list_hawser_tokens(ctx: Context = None) -> list | dict:
    """List all Hawser agent tokens (prefixes/metadata only; sensitive fields redacted)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/hawser/tokens")
    return redact_sensitive_dict(data)


async def create_hawser_token(
    name: str,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
    expires_at: str | None = None,
) -> dict:
    """Generate a new Hawser edge agent token for an environment.

    ⚠️ SECURITY WARNING: The one-time plaintext token is returned in the response and will
    appear in chat history. For production edge agents, prefer generating tokens in the Dockhand UI.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    resolved_env_id = await client.resolve_environment_id(environment_id)
    body: dict = {"name": name.strip(), "environmentId": resolved_env_id}
    if expires_at is not None and expires_at.strip():
        body["expiresAt"] = expires_at.strip()
    return await client.post("/api/hawser/tokens", json=body)


async def delete_hawser_token(token_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Revoke a Hawser edge agent token by ID."""
    if isinstance(token_id, bool) or not isinstance(token_id, int) or token_id < 1:
        raise ValueError(f"Invalid 'token_id' value {token_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete("/api/hawser/tokens", params={"id": token_id})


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
    mcp.add_tool(get_environment_image_prune_settings)
    mcp.add_tool(update_environment_image_prune_settings)
    mcp.add_tool(trigger_environment_image_prune)
    mcp.add_tool(get_environment_disk_warning)
    mcp.add_tool(update_environment_disk_warning)
    mcp.add_tool(get_environment_timezone)
    mcp.add_tool(update_environment_timezone)
    mcp.add_tool(get_environment_remote_stacks_dir)
    mcp.add_tool(update_environment_remote_stacks_dir)
    mcp.add_tool(list_environment_notifications)
    mcp.add_tool(attach_environment_notification)
    mcp.add_tool(update_environment_notification)
    mcp.add_tool(delete_environment_notification)
    mcp.add_tool(get_hawser_status)
    mcp.add_tool(list_hawser_tokens)
    mcp.add_tool(create_hawser_token)
    mcp.add_tool(delete_hawser_token)
