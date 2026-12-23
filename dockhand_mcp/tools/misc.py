"""
Miscellaneous and Tier 3 Dockhand tools.
"""

import re
from typing import Any
from mcp.server.fastmcp import FastMCP, Context
from pydantic import StrictInt
from dockhand_mcp.utils import (
    encode_path,
    redact_env_text,
    redact_sensitive_dict,
    truncate_utf8_bytes,
    validate_http_url,
    validate_positive_int,
)

_MAX_EXECUTION_LOG_BYTES = 65_536
_MAX_SCHEDULE_EXECUTIONS_LIMIT = 500



async def list_notifications(ctx: Context = None) -> list:
    """List configured notifications/webhooks."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/notifications")
    return redact_sensitive_dict(data)

async def create_notification(name: str, webhook_url: str, ctx: Context = None) -> dict:
    """Create a new Apprise notification webhook."""
    webhook_url = validate_http_url(webhook_url, label="webhook_url")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.post(
        "/api/notifications",
        json={"type": "apprise", "name": name, "config": {"urls": [webhook_url]}},
    )
    return redact_sensitive_dict(data)

async def list_schedules(ctx: Context = None) -> list:
    """List configured automation schedules."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/schedules")

async def list_templates(ctx: Context = None) -> list:
    """List available App Templates."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/templates")

async def list_labels(environment_id: int | None = None, ctx: Context = None) -> list:
    """List all unique container labels in the environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.get("/api/labels", params={"env": env_id})

async def get_preferences(ctx: Context = None) -> dict:
    """Get user preferences."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/profile/preferences")

async def set_preferences(preferences: dict, ctx: Context = None) -> dict:
    """Set user preferences."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put("/api/profile/preferences", json=preferences)

async def list_secret_providers(ctx: Context = None) -> list:
    """List configured external secret providers (e.g. HashiCorp Vault)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/secret-providers")
    return redact_sensitive_dict(data)

async def list_config_sets(ctx: Context = None) -> list:
    """List configuration sets (environment variable collections)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/config-sets")
    return redact_sensitive_dict(data)

async def get_auto_update(
    container_id: str,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Check the auto-update policy for a container."""
    if isinstance(container_id, int):
        environment_id, container_id, ctx = container_id, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.get(
        f"/api/auto-update/{encode_path(container_id)}",
        params={"env": env_id},
    )

async def set_auto_update(
    container_id: str,
    enabled: bool,
    ctx: Context = None,
    environment_id: int | None = None,
) -> dict:
    """Set the auto-update policy for a container."""
    if isinstance(container_id, int):
        environment_id, container_id, enabled, ctx = container_id, str(enabled), bool(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.post(
        f"/api/auto-update/{encode_path(container_id)}",
        json={"enabled": enabled},
        params={"env": env_id},
    )

async def get_notification(notification_id: int, ctx: Context = None) -> dict:
    """Get details of a specific notification."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/notifications/{encode_path(str(notification_id))}")
    return redact_sensitive_dict(data)

async def get_secret_provider(provider_id: int, ctx: Context = None) -> dict:
    """Get details of a specific secret provider."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/secret-providers/{encode_path(str(provider_id))}")
    return redact_sensitive_dict(data)

async def get_theme_settings(ctx: Context = None) -> dict:
    """Get UI theme settings (lightTheme / darkTheme) from user profile preferences."""
    client = ctx.request_context.lifespan_context["dockhand"]
    prefs = await client.get("/api/profile/preferences")
    if isinstance(prefs, dict):
        return {k: prefs[k] for k in ("lightTheme", "darkTheme") if k in prefs} or prefs
    return prefs

async def update_theme_settings(
    light_theme: str | None = None,
    dark_theme: str | None = None,
    ctx: Context = None,
) -> dict:
    """Update UI theme settings (lightTheme and/or darkTheme) via /api/profile/preferences."""
    body: dict[str, str] = {}
    if light_theme is not None:
        body["lightTheme"] = light_theme
    if dark_theme is not None:
        body["darkTheme"] = dark_theme
    if not body:
        raise ValueError("Provide at least one of 'light_theme' or 'dark_theme'.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put("/api/profile/preferences", json=body)

async def get_sidebar_preferences(ctx: Context = None) -> dict:
    """Get sidebar preferences."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/preferences/sidebar")

async def set_grid_preferences(grid_id: str, columns: list[dict], ctx: Context = None) -> dict:
    """Set UI grid column preferences via POST /api/preferences/grid."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/preferences/grid", json={"gridId": grid_id, "columns": columns})

async def delete_snapshots(destination_id: int, snapshot_ids: list[str], ctx: Context = None) -> dict:
    """Bulk-delete backup snapshots from a specific destination."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        "/api/backup/snapshots/batch-delete",
        json={"destinationId": destination_id, "snapshotIds": snapshot_ids}
    )

async def get_environment_order(ctx: Context = None) -> list[int]:
    """Retrieve the saved environment order (most preferred first)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get('/api/preferences/environment-order')
    return data.get('order', [])

async def set_environment_order(order: list[int], ctx: Context = None) -> list[int]:
    """Save the environment order (array of environment ids)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.post('/api/preferences/environment-order', json={'order': order})
    return data.get('order', [])

async def reset_environment_order(ctx: Context = None) -> list[int]:
    """Reset the environment order back to the default."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.delete('/api/preferences/environment-order')
    return data.get('order', [])

async def get_tag_order(ctx: Context = None) -> list[int]:
    """Retrieve the saved tag order (most preferred first)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get('/api/preferences/tag-order')
    return data.get('order', [])

async def set_tag_order(order: list[int], ctx: Context = None) -> list[int]:
    """Save the tag order (array of tag ids)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.post('/api/preferences/tag-order', json={'order': order})
    return data.get('order', [])

async def reset_tag_order(ctx: Context = None) -> list[int]:
    """Reset the tag order back to the default."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.delete('/api/preferences/tag-order')
    return data.get('order', [])

async def get_minimum_release_age(ctx: Context = None) -> dict:
    """Get the global minimum image age in hours before automatic updates apply."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/settings/minimum-release-age")

async def set_minimum_release_age(hours: int, ctx: Context = None) -> dict:
    """Set the global minimum image age in hours (0 to 720) before automatic updates apply."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/settings/minimum-release-age", json={"hours": hours})

async def create_secret_provider(name: str, type: str, config: dict, ctx: Context = None) -> dict:
    """Create a secret provider (e.g. Vault, Infisical, Doppler, 1Password Connect, Psono, SOPS).

    SECURITY WARNING: The config parameter may contain sensitive credentials in plain text.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.post("/api/secret-providers", json={"name": name, "type": type, "config": config})
    return redact_sensitive_dict(data)

async def update_secret_provider(
    provider_id: int,
    ctx: Context = None,
    name: str | None = None,
    type: str | None = None,
    config: dict | None = None,
) -> dict:
    """Update a secret provider (name, type, and/or rotate its config).

    SECURITY WARNING: The config parameter may contain sensitive credentials in plain text.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict = {}
    if name is not None:
        body["name"] = name
    if type is not None:
        body["type"] = type
    if config is not None:
        body["config"] = config
    data = await client.put(f"/api/secret-providers/{encode_path(str(provider_id))}", json=body)
    return redact_sensitive_dict(data)

async def delete_secret_provider(provider_id: int, ctx: Context = None) -> dict:
    """Delete a secret provider."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/secret-providers/{encode_path(str(provider_id))}")

async def execute_batch_operation(
    operation: str,
    entity_type: str,
    items: list[str | dict[str, Any]],
    ctx: Context = None,
    environment_id: int | None = None,
    force: bool = False,
    remove_volumes: bool = False,
) -> dict:
    """Run a bulk operation across containers, images, volumes, networks, or stacks.

    Args:
        operation: Action to perform.
            - containers: 'start', 'stop', 'restart', 'pause', 'unpause', 'remove'
            - images: 'remove'
            - volumes: 'remove'
            - networks: 'remove'
            - stacks: 'start', 'stop', 'restart', 'down'
        entity_type: Type of entity ('containers', 'images', 'volumes', 'networks', 'stacks').
        items: List of target identifiers. Can be passed as:
            - Plain strings (e.g. ['radarr', 'sonarr'] or ['sha256:...'])
            - Dictionaries:
                - containers: [{'id': '...'}, {'name': '...'}]
                - images: [{'id': 'sha256:...'}]
                - volumes: [{'name': 'volume_name'}]
                - networks: [{'id': '...'} or {'name': '...'}]
                - stacks: [{'name': 'stack_name'}]
        environment_id: Optional target environment ID.
        force: Force removal for containers, images, or networks (default False).
        remove_volumes: Remove associated volumes when removing containers/stacks (default False).
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    params = {"env": env_id}

    normalized_items: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, str):
            if entity_type in ("stacks", "volumes"):
                normalized_items.append({"name": item})
            else:
                normalized_items.append({"id": item})
        elif isinstance(item, dict):
            normalized_items.append(item)
        else:
            raise ValueError(f"Invalid batch item: {item}. Must be a string identifier or a dictionary.")

    body = {
        "operation": operation,
        "entityType": entity_type,
        "items": normalized_items,
        "options": {"force": force, "removeVolumes": remove_volumes},
    }
    return await client.post_sse("/api/batch", json=body, params=params)

async def get_language_preference(ctx: Context = None) -> dict:
    """Get the interface language preference stored on the server (returns {'language': str | None})."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/preferences/language")

VALID_LOCALE_RE = re.compile(r"^[a-zA-Z]{2}(?:-[a-zA-Z0-9]{2,4})?$")

async def set_language_preference(ctx: Context = None, language: str | None = None) -> dict:
    """Set the interface language preference on the server (locale code, or None to follow browser).

    Supported locales include:
      - 'en' (English), 'de' (German), 'es-ES' (Spanish), 'ru' (Russian),
      - 'uk' (Ukrainian), 'tr' (Turkish), 'pt-BR' (Portuguese - Brazil),
      - 'fr-FR' (French), 'fr-CA' (French - Canada), 'it' (Italian),
      - 'nl' (Dutch), 'nb-NO' (Norwegian Bokmål), 'pl' (Polish), 'bg' (Bulgarian),
      - 'ja' (Japanese), 'ko' (Korean), 'zh-CN' (Simplified Chinese), 'zh-TW' (Traditional Chinese).

    Args:
        ctx: FastMCP Context.
        language: Locale code (e.g. 'es-ES', 'ru', 'en', 'fr-FR') or None to follow browser.
    """
    if isinstance(ctx, str) or (ctx is not None and not hasattr(ctx, "request_context")):
        language, ctx = ctx, language
    elif hasattr(language, "request_context"):
        ctx, language = language, None

    if language is not None:
        clean_lang = language.strip()
        if not VALID_LOCALE_RE.match(clean_lang):
            raise ValueError(
                f"Invalid language locale code: '{language}'. "
                "Expected format like 'en', 'es', 'ru', or 'fr-FR'."
            )
        language = clean_lang

    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put("/api/preferences/language", json={"language": language})

async def get_pinned_digest_report(ctx: Context = None) -> dict:
    """Get whether moved digests on pinned images are reported globally (returns {'enabled': bool})."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/settings/pinned-digest-report")

async def set_pinned_digest_report(enabled: bool, ctx: Context = None) -> dict:
    """Set whether moved digests on pinned images are reported globally."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/settings/pinned-digest-report", json={"enabled": enabled})

async def run_schedule(
    schedule_type: str,
    schedule_id: StrictInt,
    ctx: Context = None,
) -> dict:
    """Manually trigger a single run of a schedule outside its cron by type and ID."""
    if not isinstance(schedule_type, str) or not schedule_type.strip():
        raise ValueError("'schedule_type' must be a non-empty string.")
    if isinstance(schedule_id, bool) or not isinstance(schedule_id, int) or schedule_id < 1:
        raise ValueError(f"Invalid 'schedule_id' value {schedule_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        f"/api/schedules/{encode_path(schedule_type.strip())}/{encode_path(str(schedule_id))}/run"
    )


async def toggle_schedule(
    schedule_type: str,
    schedule_id: StrictInt,
    ctx: Context = None,
) -> dict:
    """Toggle a schedule's enabled/disabled state by type and ID."""
    if not isinstance(schedule_type, str) or not schedule_type.strip():
        raise ValueError("'schedule_type' must be a non-empty string.")
    if isinstance(schedule_id, bool) or not isinstance(schedule_id, int) or schedule_id < 1:
        raise ValueError(f"Invalid 'schedule_id' value {schedule_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        f"/api/schedules/{encode_path(schedule_type.strip())}/{encode_path(str(schedule_id))}/toggle"
    )


async def toggle_system_schedule(schedule_id: str, ctx: Context = None) -> dict:
    """Toggle one of the built-in system cleanup jobs (schedule/event/scanner cleanup) on or off."""
    if not isinstance(schedule_id, str) or not schedule_id.strip():
        raise ValueError("'schedule_id' must be a non-empty string.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(f"/api/schedules/system/{encode_path(schedule_id.strip())}/toggle")


async def delete_schedule(
    schedule_type: str,
    schedule_id: StrictInt,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Delete (or disable, for policy-driven types) a schedule by type and ID."""
    if not isinstance(schedule_type, str) or not schedule_type.strip():
        raise ValueError("'schedule_type' must be a non-empty string.")
    if isinstance(schedule_id, bool) or not isinstance(schedule_id, int) or schedule_id < 1:
        raise ValueError(f"Invalid 'schedule_id' value {schedule_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(
        f"/api/schedules/{encode_path(schedule_type.strip())}/{encode_path(str(schedule_id))}"
    )


async def list_schedule_executions(
    ctx: Context = None,
    schedule_type: str | None = None,
    schedule_id: StrictInt | None = None,
    environment_id: StrictInt | None = None,
    status: str | None = None,
    triggered_by: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    limit: StrictInt = 25,
    offset: StrictInt = 0,
) -> dict:
    """List schedule execution history with server-side filtering and pagination (default limit 25)."""
    limit = validate_positive_int(limit, "limit", max_value=_MAX_SCHEDULE_EXECUTIONS_LIMIT)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if schedule_id is not None:
        params["scheduleId"] = schedule_id
    if environment_id is not None:
        params["environmentId"] = environment_id
    for api_key, val in (
        ("scheduleType", schedule_type),
        ("status", status),
        ("triggeredBy", triggered_by),
        ("fromDate", from_date),
        ("toDate", to_date),
    ):
        if val is not None and val.strip():
            params[api_key] = val.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/schedules/executions", params=params)


async def get_schedule_execution(
    execution_id: StrictInt,
    ctx: Context = None,
    max_log_bytes: StrictInt = 16384,
) -> dict:
    """Get a single schedule execution including its logs (secrets redacted and truncated to max_log_bytes)."""
    if isinstance(execution_id, bool) or not isinstance(execution_id, int) or execution_id < 1:
        raise ValueError(f"Invalid 'execution_id' value {execution_id!r}: must be a positive integer.")
    if (
        isinstance(max_log_bytes, bool)
        or not isinstance(max_log_bytes, int)
        or max_log_bytes < 1
        or max_log_bytes > _MAX_EXECUTION_LOG_BYTES
    ):
        raise ValueError(
            f"Invalid 'max_log_bytes' value {max_log_bytes!r}: must be an integer between 1 and {_MAX_EXECUTION_LOG_BYTES}."
        )
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/schedules/executions/{encode_path(str(execution_id))}")
    if isinstance(data, dict):
        data = dict(data)
        for key in ("logs", "output", "error"):
            val = data.get(key)
            if isinstance(val, str):
                cleaned = redact_env_text(val) or ""
                cleaned, was_truncated = truncate_utf8_bytes(cleaned, max_log_bytes)
                if was_truncated:
                    cleaned = cleaned + f"\n... [TRUNCATED AT {max_log_bytes} BYTES]"
                    data["truncated"] = True
                data[key] = cleaned
    return data


async def delete_schedule_execution(execution_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a single schedule execution record."""
    if isinstance(execution_id, bool) or not isinstance(execution_id, int) or execution_id < 1:
        raise ValueError(f"Invalid 'execution_id' value {execution_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/schedules/executions/{encode_path(str(execution_id))}")


async def get_schedule_settings(ctx: Context = None) -> dict:
    """Get the schedules-page display preference (hideSystemJobs)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/schedules/settings")


async def update_schedule_settings(hide_system_jobs: bool, ctx: Context = None) -> dict:
    """Update the schedules-page display preference (hideSystemJobs) for the current user."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put("/api/schedules/settings", json={"hideSystemJobs": hide_system_jobs})


async def get_general_settings(ctx: Context = None) -> dict:
    """Get global (instance-wide) Dockhand general settings (sensitive fields redacted)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/settings/general")
    return redact_sensitive_dict(data)


async def update_general_settings(settings: dict[str, Any], ctx: Context = None) -> dict:
    """Update global Dockhand general settings (only supplied keys are written)."""
    if not isinstance(settings, dict) or not settings:
        raise ValueError("'settings' must be a non-empty dictionary of general settings to update.")
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post("/api/settings/general", json=settings)
    return redact_sensitive_dict(res)


async def get_semver_settings(ctx: Context = None) -> dict:
    """Get the global newer-version-tag (semver) detection configuration."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/settings/semver")


async def update_semver_settings(
    ctx: Context = None,
    enabled: bool | None = None,
    max_bump: str | None = None,
    match_flavor: bool | None = None,
    include_prerelease: bool | None = None,
    reject_older_images: bool | None = None,
) -> dict:
    """Update the global newer-version-tag (semver) detection configuration."""
    body: dict[str, Any] = {}
    if enabled is not None:
        body["enabled"] = enabled
    if max_bump is not None and max_bump.strip():
        body["maxBump"] = max_bump.strip().lower()
    if match_flavor is not None:
        body["matchFlavor"] = match_flavor
    if include_prerelease is not None:
        body["includePrerelease"] = include_prerelease
    if reject_older_images is not None:
        body["rejectOlderImages"] = reject_older_images
    if not body:
        raise ValueError("At least one semver setting must be provided.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/settings/semver", json=body)


async def get_config_set(config_set_id: StrictInt, ctx: Context = None) -> dict:
    """Fetch a single reusable config set by ID (sensitive fields redacted)."""
    if isinstance(config_set_id, bool) or not isinstance(config_set_id, int) or config_set_id < 1:
        raise ValueError(f"Invalid 'config_set_id' value {config_set_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/config-sets/{encode_path(str(config_set_id))}")
    return redact_sensitive_dict(data)


async def update_config_set(
    config_set_id: StrictInt,
    ctx: Context = None,
    name: str | None = None,
    description: str | None = None,
    env_vars: list[dict[str, Any]] | dict[str, Any] | None = None,
    labels: list[dict[str, Any]] | dict[str, str] | None = None,
    ports: list[Any] | None = None,
    volumes: list[Any] | None = None,
    network_mode: str | None = None,
    restart_policy: str | None = None,
) -> dict:
    """Update an existing reusable config set by ID."""
    if isinstance(config_set_id, bool) or not isinstance(config_set_id, int) or config_set_id < 1:
        raise ValueError(f"Invalid 'config_set_id' value {config_set_id!r}: must be a positive integer.")
    body: dict[str, Any] = {}
    if env_vars is not None:
        body["envVars"] = (
            [{"key": str(k), "value": str(v)} for k, v in env_vars.items()]
            if isinstance(env_vars, dict)
            else env_vars
        )
    if labels is not None:
        body["labels"] = (
            [{"key": str(k), "value": str(v)} for k, v in labels.items()]
            if isinstance(labels, dict)
            else labels
        )
    for api_key, val in (
        ("name", name),
        ("description", description),
        ("ports", ports),
        ("volumes", volumes),
        ("networkMode", network_mode),
        ("restartPolicy", restart_policy),
    ):
        if val is not None:
            body[api_key] = val
    if not body:
        raise ValueError("At least one field must be provided to update a config set.")
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.put(f"/api/config-sets/{encode_path(str(config_set_id))}", json=body)
    return redact_sensitive_dict(res)


async def delete_config_set(config_set_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a reusable config set by ID."""
    if isinstance(config_set_id, bool) or not isinstance(config_set_id, int) or config_set_id < 1:
        raise ValueError(f"Invalid 'config_set_id' value {config_set_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/config-sets/{encode_path(str(config_set_id))}")


async def test_secret_provider(
    provider_id: StrictInt,
    ctx: Context = None,
    config: dict[str, Any] | None = None,
) -> dict:
    """Test connectivity for a stored secret provider (optionally against override config fields)."""
    if isinstance(provider_id, bool) or not isinstance(provider_id, int) or provider_id < 1:
        raise ValueError(f"Invalid 'provider_id' value {provider_id!r}: must be a positive integer.")
    body: dict[str, Any] = {"config": config} if config is not None else {}
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post(f"/api/secret-providers/{encode_path(str(provider_id))}/test", json=body)
    return redact_sensitive_dict(res)


async def probe_secret_provider(
    provider_id: StrictInt,
    ctx: Context = None,
    selector: str | None = None,
    refs: list[str] | None = None,
    stack: str | None = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """Live-probe which secret key NAMES exist in a stored secret provider (key names only; secret values never leave Dockhand)."""
    if isinstance(provider_id, bool) or not isinstance(provider_id, int) or provider_id < 1:
        raise ValueError(f"Invalid 'provider_id' value {provider_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict[str, Any] = {}
    if selector is not None and selector.strip():
        body["selector"] = selector.strip()
    if refs is not None:
        body["refs"] = refs
    if stack is not None and stack.strip():
        body["stack"] = stack.strip()
        body["env"] = await client.resolve_environment_id(environment_id)
    elif environment_id is not None:
        body["env"] = environment_id
    res = await client.post(f"/api/secret-providers/{encode_path(str(provider_id))}/probe", json=body)
    return redact_sensitive_dict(res)


async def get_default_secret_provider(ctx: Context = None) -> dict:
    """Get the global default secret provider preselected for new stacks."""
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.get("/api/secret-providers/default")
    return redact_sensitive_dict(res)


async def set_default_secret_provider(
    provider_id: StrictInt | None = None,
    ctx: Context = None,
) -> dict:
    """Set (or clear with provider_id=None) the global default secret provider."""
    if provider_id is not None and (isinstance(provider_id, bool) or not isinstance(provider_id, int) or provider_id < 1):
        raise ValueError(f"Invalid 'provider_id' value {provider_id!r}: must be a positive integer or None.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put("/api/secret-providers/default", json={"providerId": provider_id})


async def test_notification(notification_id: StrictInt, ctx: Context = None) -> dict:
    """Send a test notification through a saved notification channel."""
    if isinstance(notification_id, bool) or not isinstance(notification_id, int) or notification_id < 1:
        raise ValueError(f"Invalid 'notification_id' value {notification_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(f"/api/notifications/{encode_path(str(notification_id))}/test")


async def list_notification_event_types(ctx: Context = None) -> dict | list:
    """List all available notification event types grouped by category."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/notifications/trigger-test")


async def trigger_test_notification(
    event_type: str,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
    payload: dict[str, Any] | None = None,
) -> dict:
    """Trigger a test notification for a specific event type."""
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("'event_type' must be a non-empty string.")
    cleaned_event = event_type.strip()
    effective_payload = (
        payload
        if payload is not None
        else {"title": f"Test notification ({cleaned_event})", "message": f"Triggered test for {cleaned_event}"}
    )
    if not isinstance(effective_payload, dict) or not effective_payload.get("title") or not effective_payload.get("message"):
        raise ValueError("'payload' must be a dict containing non-empty 'title' and 'message'.")
    body: dict[str, Any] = {"eventType": cleaned_event, "payload": effective_payload}
    if environment_id is not None:
        body["environmentId"] = environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/notifications/trigger-test", json=body)


def register_misc_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_notifications)
    mcp.add_tool(get_notification)
    mcp.add_tool(create_notification)
    mcp.add_tool(test_notification)
    mcp.add_tool(list_notification_event_types)
    mcp.add_tool(trigger_test_notification)
    mcp.add_tool(list_schedules)
    mcp.add_tool(run_schedule)
    mcp.add_tool(toggle_schedule)
    mcp.add_tool(toggle_system_schedule)
    mcp.add_tool(delete_schedule)
    mcp.add_tool(list_schedule_executions)
    mcp.add_tool(get_schedule_execution)
    mcp.add_tool(delete_schedule_execution)
    mcp.add_tool(get_schedule_settings)
    mcp.add_tool(update_schedule_settings)
    mcp.add_tool(list_templates)
    mcp.add_tool(list_labels)
    mcp.add_tool(get_preferences)
    mcp.add_tool(set_preferences)
    mcp.add_tool(get_theme_settings)
    mcp.add_tool(update_theme_settings)
    mcp.add_tool(get_sidebar_preferences)
    mcp.add_tool(set_grid_preferences)
    mcp.add_tool(list_secret_providers)
    mcp.add_tool(get_secret_provider)
    mcp.add_tool(create_secret_provider)
    mcp.add_tool(update_secret_provider)
    mcp.add_tool(delete_secret_provider)
    mcp.add_tool(test_secret_provider)
    mcp.add_tool(probe_secret_provider)
    mcp.add_tool(get_default_secret_provider)
    mcp.add_tool(set_default_secret_provider)
    mcp.add_tool(list_config_sets)
    mcp.add_tool(get_config_set)
    mcp.add_tool(update_config_set)
    mcp.add_tool(delete_config_set)
    mcp.add_tool(get_auto_update)
    mcp.add_tool(set_auto_update)
    mcp.add_tool(delete_snapshots)
    mcp.add_tool(get_environment_order)
    mcp.add_tool(set_environment_order)
    mcp.add_tool(reset_environment_order)
    mcp.add_tool(get_tag_order)
    mcp.add_tool(set_tag_order)
    mcp.add_tool(reset_tag_order)
    mcp.add_tool(get_minimum_release_age)
    mcp.add_tool(set_minimum_release_age)
    mcp.add_tool(execute_batch_operation)
    mcp.add_tool(get_language_preference)
    mcp.add_tool(set_language_preference)
    mcp.add_tool(get_pinned_digest_report)
    mcp.add_tool(set_pinned_digest_report)
    mcp.add_tool(get_general_settings)
    mcp.add_tool(update_general_settings)
    mcp.add_tool(get_semver_settings)
    mcp.add_tool(update_semver_settings)

