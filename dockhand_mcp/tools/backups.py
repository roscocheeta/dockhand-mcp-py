"""
Backup and restore management tools (Dockhand /api/backup/*).

Covers all phases of Dockhand's restic-based backup subsystem:
- Destinations (CRUD, init, test, verify, maintenance tasks, key rotation)
- Backup configurations (CRUD, manual run, stop)
- Snapshots (list, delete, batch delete, browse, metadata, bounded file dump, diff)
- Restore (preview, SSE restore, stop) and stack path/directory helpers
"""

import fnmatch
from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from pydantic import StrictInt

from dockhand_mcp.utils import (
    encode_path,
    is_secret_key,
    paginate_items,
    redact_env_text,
    redact_sensitive_dict,
    strip_nulls,
)

_VALID_BACKUP_TARGET_TYPES = frozenset({"container", "stack"})
_VALID_BACKUP_TASKS = frozenset({
    "unlock",
    "check",
    "prune",
    "stats",
    "repair-index",
    "repair-snapshots",
})
_DEFAULT_DUMP_MAX_BYTES = 32_768
_MAX_DUMP_BYTES = 262_144
_SENSITIVE_FILE_EXTENSIONS = (".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties")


def _require_positive_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"Invalid '{name}' value {val!r}: must be a positive integer.")
    return val


def _require_non_empty_str(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"'{name}' must be a non-empty string.")
    return val.strip()


def _validate_target_type(target_type: str) -> str:
    cleaned = target_type.strip().lower()
    if cleaned not in _VALID_BACKUP_TARGET_TYPES:
        raise ValueError(
            f"Invalid target_type {target_type!r}; expected one of {sorted(_VALID_BACKUP_TARGET_TYPES)}."
        )
    return cleaned


def _redact_backup_payload(data: Any) -> Any:
    """Recursively redact passwords, SSH/TLS keys, and secret envVars from backup responses."""
    redacted = redact_sensitive_dict(data)
    if isinstance(redacted, dict):
        env_vars = redacted.get("envVars")
        if isinstance(env_vars, dict):
            redacted = dict(redacted)
            redacted["envVars"] = {
                k: ("***REDACTED***" if is_secret_key(str(k)) else v)
                for k, v in env_vars.items()
            }
    return strip_nulls(redacted)


def _compact_destination(dest: Any) -> Any:
    if not isinstance(dest, dict):
        return dest
    clean = _redact_backup_payload(dest)
    return strip_nulls({
        "id": clean.get("id"),
        "name": clean.get("name"),
        "repository": clean.get("repository"),
        "hostPath": clean.get("hostPath"),
        "testStatus": clean.get("testStatus"),
        "lastTestedAt": clean.get("lastTestedAt"),
        "initialized": clean.get("initialized"),
    })


def _compact_config(cfg: Any) -> Any:
    if not isinstance(cfg, dict):
        return cfg
    clean = _redact_backup_payload(cfg)
    return strip_nulls({
        "id": clean.get("id"),
        "destinationId": clean.get("destinationId"),
        "environmentId": clean.get("environmentId"),
        "type": clean.get("type"),
        "targetName": clean.get("targetName"),
        "enabled": clean.get("enabled"),
        "allVolumes": clean.get("allVolumes"),
        "stopBeforeBackup": clean.get("stopBeforeBackup"),
        "schedule": clean.get("schedule"),
        "lastRunAt": clean.get("lastRunAt"),
        "lastStatus": clean.get("lastStatus"),
    })


def _compact_snapshot(snap: Any) -> Any:
    if not isinstance(snap, dict):
        return snap
    return strip_nulls({
        "id": snap.get("short_id") or snap.get("shortId") or snap.get("id"),
        "fullId": snap.get("id"),
        "time": snap.get("time"),
        "hostname": snap.get("hostname"),
        "tags": snap.get("tags"),
        "paths": snap.get("paths"),
        "destinationId": snap.get("destinationId"),
        "destinationName": snap.get("destinationName"),
        "configId": snap.get("configId"),
    })


def _paginate_nested_list(data: Any, list_key: str, limit: int, offset: int) -> Any:
    """Paginate either a bare list or a dict containing a list under list_key."""
    if isinstance(data, list):
        return paginate_items(data, limit=limit, offset=offset)
    if isinstance(data, dict) and isinstance(data.get(list_key), list):
        out = dict(data)
        paged = paginate_items(data[list_key], limit=limit, offset=offset)
        out[list_key] = paged["items"]
        out["total"] = paged["total"]
        out["offset"] = paged["offset"]
        out["limit"] = paged["limit"]
        out["hasMore"] = paged["hasMore"]
        return out
    return data


# ── Destinations ─────────────────────────────────────────────────────────


async def list_backup_destinations(
    ctx: Context = None,
    search: str | None = None,
    limit: StrictInt | None = None,
    offset: StrictInt = 0,
) -> list | dict:
    """List configured restic backup destinations with compact fields and credentials stripped."""
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/backup/destinations")
    items_raw = data.get("destinations") if isinstance(data, dict) and isinstance(data.get("destinations"), list) else data
    if isinstance(items_raw, list):
        items = [_compact_destination(d) for d in items_raw]
        if search:
            pat = search.strip().lower()
            items = [
                d for d in items
                if isinstance(d, dict)
                and (
                    fnmatch.fnmatchcase(str(d.get("name") or "").lower(), pat)
                    or fnmatch.fnmatchcase(str(d.get("repository") or "").lower(), pat)
                )
            ]
        return paginate_items(items, limit=limit, offset=offset)
    return _redact_backup_payload(data)


async def get_backup_destination(destination_id: StrictInt, ctx: Context = None) -> dict:
    """Get details for a single backup destination. Passwords, SSH private keys, TLS certs, and secret env vars are redacted."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/backup/destinations/{encode_path(str(dest_id))}")
    return _redact_backup_payload(data)


async def create_backup_destination(
    name: str,
    repository: str,
    ctx: Context = None,
    password: str | None = None,
    env_vars: dict[str, str] | None = None,
    flags: list[str] | None = None,
    backup_flags: list[str] | None = None,
    restore_flags: list[str] | None = None,
    host_path: str | None = None,
    cacert: str | None = None,
    tls_client_cert: str | None = None,
    ssh_private_key: str | None = None,
    ssh_known_hosts: str | None = None,
    policies: dict[str, Any] | None = None,
) -> dict:
    """Create a restic backup destination and initialize/test the repository.

    ⚠️ SECURITY WARNING: Repository passwords, SSH private keys, and cloud env_vars passed
    here appear in chat history. For production credentials, prefer creating destinations
    in the Dockhand web UI.
    """
    body: dict[str, Any] = {
        "name": _require_non_empty_str(name, "name"),
        "repository": _require_non_empty_str(repository, "repository"),
    }
    for api_key, val in (
        ("password", password),
        ("envVars", env_vars),
        ("flags", flags),
        ("backupFlags", backup_flags),
        ("restoreFlags", restore_flags),
        ("hostPath", host_path),
        ("cacert", cacert),
        ("tlsClientCert", tls_client_cert),
        ("sshPrivateKey", ssh_private_key),
        ("sshKnownHosts", ssh_known_hosts),
        ("policies", policies),
    ):
        if val is not None:
            body[api_key] = val
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post("/api/backup/destinations", json=body)
    return _redact_backup_payload(res)


async def update_backup_destination(
    destination_id: StrictInt,
    ctx: Context = None,
    name: str | None = None,
    repository: str | None = None,
    password: str | None = None,
    env_vars: dict[str, str] | None = None,
    flags: list[str] | None = None,
    backup_flags: list[str] | None = None,
    restore_flags: list[str] | None = None,
    host_path: str | None = None,
    cacert: str | None = None,
    tls_client_cert: str | None = None,
    ssh_private_key: str | None = None,
    ssh_known_hosts: str | None = None,
    policies: dict[str, Any] | None = None,
) -> dict:
    """Update an existing backup destination.

    ⚠️ SECURITY WARNING: Avoid passing plaintext production credentials through chat.
    """
    dest_id = _require_positive_int(destination_id, "destination_id")
    body: dict[str, Any] = {}
    for api_key, val in (
        ("name", name),
        ("repository", repository),
        ("password", password),
        ("envVars", env_vars),
        ("flags", flags),
        ("backupFlags", backup_flags),
        ("restoreFlags", restore_flags),
        ("hostPath", host_path),
        ("cacert", cacert),
        ("tlsClientCert", tls_client_cert),
        ("sshPrivateKey", ssh_private_key),
        ("sshKnownHosts", ssh_known_hosts),
        ("policies", policies),
    ):
        if val is not None:
            body[api_key] = val
    if not body:
        raise ValueError("At least one field must be provided to update a backup destination.")
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.put(f"/api/backup/destinations/{encode_path(str(dest_id))}", json=body)
    return _redact_backup_payload(res)


async def delete_backup_destination(destination_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a backup destination and unregister all dependent backup schedules."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/backup/destinations/{encode_path(str(dest_id))}")


async def init_backup_destination(destination_id: StrictInt, ctx: Context = None) -> dict:
    """Initialize the restic repository for a saved backup destination."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(f"/api/backup/destinations/{encode_path(str(dest_id))}/init")


async def test_backup_destination(
    ctx: Context = None,
    destination_id: StrictInt | None = None,
    repository: str | None = None,
    password: str | None = None,
    env_vars: dict[str, str] | None = None,
    cacert: str | None = None,
    tls_client_cert: str | None = None,
    ssh_private_key: str | None = None,
    ssh_known_hosts: str | None = None,
) -> dict:
    """Test connectivity to a saved backup destination (by destination_id) or an inline repository.

    ⚠️ SECURITY WARNING: Avoid passing plaintext production credentials inline through chat.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    if destination_id is not None and repository is None and all(
        v is None for v in (password, env_vars, cacert, tls_client_cert, ssh_private_key, ssh_known_hosts)
    ):
        dest_id = _require_positive_int(destination_id, "destination_id")
        res = await client.post(f"/api/backup/destinations/{encode_path(str(dest_id))}/test")
        return _redact_backup_payload(res)

    if destination_id is None and (repository is None or not repository.strip()):
        raise ValueError("Provide either 'destination_id' or an inline 'repository' to test.")

    body: dict[str, Any] = {}
    if destination_id is not None:
        body["destinationId"] = _require_positive_int(destination_id, "destination_id")
    for api_key, val in (
        ("repository", repository),
        ("password", password),
        ("envVars", env_vars),
        ("cacert", cacert),
        ("tlsClientCert", tls_client_cert),
        ("sshPrivateKey", ssh_private_key),
        ("sshKnownHosts", ssh_known_hosts),
    ):
        if val is not None:
            body[api_key] = val
    res = await client.post("/api/backup/destinations/test", json=body)
    return _redact_backup_payload(res)


async def verify_backup_destination(
    destination_id: StrictInt,
    ctx: Context = None,
    data_subset: str | None = None,
) -> dict:
    """Verify backup integrity for a destination by reading a data subset (SSE stream)."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    body: dict[str, Any] = {}
    if data_subset is not None and data_subset.strip():
        body["dataSubset"] = data_subset.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post_sse(
        f"/api/backup/destinations/{encode_path(str(dest_id))}/verify",
        json=body,
    )


async def run_backup_destination_task(
    destination_id: StrictInt,
    task: str,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Run a restic maintenance task ('unlock', 'check', 'prune', 'stats', 'repair-index', 'repair-snapshots')."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    cleaned_task = task.strip().lower()
    if cleaned_task not in _VALID_BACKUP_TASKS:
        raise ValueError(
            f"Invalid task {task!r}; expected one of {sorted(_VALID_BACKUP_TASKS)}."
        )
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        f"/api/backup/destinations/{encode_path(str(dest_id))}/task",
        json={"task": cleaned_task},
    )


async def rotate_backup_destination_key(
    destination_id: StrictInt,
    current_password: str,
    new_password: str,
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Rotate the restic repository encryption password for a destination.

    ⚠️ SECURITY WARNING: Both passwords pass through chat history. Prefer rotating keys in the Dockhand web UI.
    """
    dest_id = _require_positive_int(destination_id, "destination_id")
    cur_pw = _require_non_empty_str(current_password, "current_password")
    new_pw = _require_non_empty_str(new_password, "new_password")
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post(
        f"/api/backup/destinations/{encode_path(str(dest_id))}/rotate-key",
        json={"currentPassword": cur_pw, "newPassword": new_pw},
    )
    return _redact_backup_payload(res)


# ── Backup Configurations ────────────────────────────────────────────────


async def list_backup_configs(
    ctx: Context = None,
    environment_id: StrictInt | None = None,
    target_type: str | None = None,
    target: str | None = None,
    search: str | None = None,
    limit: StrictInt | None = None,
    offset: StrictInt = 0,
) -> list | dict:
    """List backup configurations with optional filtering and pagination."""
    params: dict[str, Any] = {}
    if environment_id is not None:
        params["env"] = _require_positive_int(environment_id, "environment_id")
    if target_type is not None:
        params["type"] = _validate_target_type(target_type)
    if target is not None and target.strip():
        params["target"] = target.strip()

    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/backup/configs", params=params or None)
    items_raw = data.get("configs") if isinstance(data, dict) and isinstance(data.get("configs"), list) else data
    if isinstance(items_raw, list):
        items = [_compact_config(c) for c in items_raw]
        if search:
            pat = search.strip().lower()
            items = [
                c for c in items
                if isinstance(c, dict)
                and fnmatch.fnmatchcase(str(c.get("targetName") or "").lower(), pat)
            ]
        return paginate_items(items, limit=limit, offset=offset)
    return _redact_backup_payload(data)


async def get_backup_config(config_id: StrictInt, ctx: Context = None) -> dict:
    """Get details for a single backup configuration by ID."""
    cfg_id = _require_positive_int(config_id, "config_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/backup/configs/{encode_path(str(cfg_id))}")
    return _redact_backup_payload(data)


async def create_backup_config(
    destination_id: StrictInt,
    target_name: str,
    target_type: str,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
    enabled: bool = True,
    all_volumes: bool = True,
    selected_volumes: list[str] | None = None,
    stop_before_backup: bool = False,
    schedule: dict[str, Any] | str | None = None,
    retention: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    tags: list[str] | None = None,
) -> dict:
    """Create a container or stack backup configuration and register its schedule when enabled."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    cleaned_target = _require_non_empty_str(target_name, "target_name")
    cleaned_type = _validate_target_type(target_type)

    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    body: dict[str, Any] = {
        "destinationId": dest_id,
        "targetName": cleaned_target,
        "type": cleaned_type,
        "environmentId": env_id,
        "enabled": enabled,
        "allVolumes": all_volumes,
        "stopBeforeBackup": stop_before_backup,
    }
    for api_key, val in (
        ("selectedVolumes", selected_volumes),
        ("schedule", schedule),
        ("retention", retention),
        ("options", options),
        ("tags", tags),
    ):
        if val is not None:
            body[api_key] = val
    res = await client.post("/api/backup/configs", json=body)
    return _redact_backup_payload(res)


async def update_backup_config(
    config_id: StrictInt,
    ctx: Context = None,
    destination_id: StrictInt | None = None,
    enabled: bool | None = None,
    all_volumes: bool | None = None,
    selected_volumes: list[str] | None = None,
    stop_before_backup: bool | None = None,
    schedule: dict[str, Any] | str | None = None,
    retention: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    tags: list[str] | None = None,
) -> dict:
    """Update an existing backup configuration."""
    cfg_id = _require_positive_int(config_id, "config_id")
    body: dict[str, Any] = {}
    if destination_id is not None:
        body["destinationId"] = _require_positive_int(destination_id, "destination_id")
    for api_key, val in (
        ("enabled", enabled),
        ("allVolumes", all_volumes),
        ("selectedVolumes", selected_volumes),
        ("stopBeforeBackup", stop_before_backup),
        ("schedule", schedule),
        ("retention", retention),
        ("options", options),
        ("tags", tags),
    ):
        if val is not None:
            body[api_key] = val
    if not body:
        raise ValueError("At least one field must be provided to update a backup configuration.")
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.put(f"/api/backup/configs/{encode_path(str(cfg_id))}", json=body)
    return _redact_backup_payload(res)


async def delete_backup_config(
    config_id: StrictInt,
    ctx: Context = None,
    delete_snapshots: bool = False,
) -> dict:
    """⚠️ DESTRUCTIVE: Delete a backup configuration and optionally forget its snapshots."""
    cfg_id = _require_positive_int(config_id, "config_id")
    params = {"deleteSnapshots": "true"} if delete_snapshots else None
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/backup/configs/{encode_path(str(cfg_id))}", params=params)


async def run_backup_config(config_id: StrictInt, ctx: Context = None) -> dict:
    """Trigger a manual backup run for a configuration (SSE stream)."""
    cfg_id = _require_positive_int(config_id, "config_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post_sse(f"/api/backup/configs/{encode_path(str(cfg_id))}/run")


async def stop_backup_config(config_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Cancel an in-flight backup run for a configuration."""
    cfg_id = _require_positive_int(config_id, "config_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(f"/api/backup/configs/{encode_path(str(cfg_id))}/stop")


# ── Snapshots ────────────────────────────────────────────────────────────


async def list_backup_snapshots(
    ctx: Context = None,
    config_id: StrictInt | None = None,
    destination_id: StrictInt | None = None,
    all_destinations: bool = False,
    limit: StrictInt = 50,
    offset: StrictInt = 0,
) -> list | dict:
    """List restic snapshots for a backup config, a single destination, or all destinations (default limit 50)."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")

    params: dict[str, Any] = {}
    if config_id is not None:
        params["configId"] = _require_positive_int(config_id, "config_id")
    if destination_id is not None:
        params["destinationId"] = _require_positive_int(destination_id, "destination_id")
    if all_destinations:
        params["allDestinations"] = "true"

    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get("/api/backup/snapshots", params=params or None)
    if isinstance(data, list):
        return paginate_items([_compact_snapshot(s) for s in data], limit=limit, offset=offset)
    if isinstance(data, dict) and isinstance(data.get("snapshots"), list):
        out = dict(data)
        out["snapshots"] = [_compact_snapshot(s) for s in data["snapshots"]]
        return _paginate_nested_list(out, "snapshots", limit=limit, offset=offset)
    return data


async def delete_backup_snapshot(
    snapshot_id: str,
    destination_id: StrictInt,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Permanently forget and prune a single snapshot from a destination."""
    snap_id = _require_non_empty_str(snapshot_id, "snapshot_id")
    dest_id = _require_positive_int(destination_id, "destination_id")
    params: dict[str, Any] = {"destinationId": dest_id}
    if environment_id is not None:
        params["env"] = _require_positive_int(environment_id, "environment_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/backup/snapshots/{encode_path(snap_id)}", params=params)


async def batch_delete_backup_snapshots(
    destination_id: StrictInt,
    snapshot_ids: list[str],
    ctx: Context = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Forget and prune multiple snapshots from a destination in one restic operation."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    if not isinstance(snapshot_ids, list) or not snapshot_ids:
        raise ValueError("'snapshot_ids' must be a non-empty list of snapshot IDs.")
    cleaned_ids = [_require_non_empty_str(s, "snapshot_ids item") for s in snapshot_ids]
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(
        "/api/backup/snapshots/batch-delete",
        json={"destinationId": dest_id, "snapshotIds": cleaned_ids},
    )


async def browse_backup_snapshot(
    snapshot_id: str,
    destination_id: StrictInt,
    ctx: Context = None,
    path: str = "/",
    environment_id: StrictInt | None = None,
    limit: StrictInt = 100,
    offset: StrictInt = 0,
) -> list | dict:
    """List directory entries at a path inside a restic snapshot (paginated, default limit 100)."""
    snap_id = _require_non_empty_str(snapshot_id, "snapshot_id")
    dest_id = _require_positive_int(destination_id, "destination_id")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")

    params: dict[str, Any] = {"destinationId": dest_id, "path": path or "/"}
    if environment_id is not None:
        params["env"] = _require_positive_int(environment_id, "environment_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(f"/api/backup/snapshots/{encode_path(snap_id)}/browse", params=params)
    return _paginate_nested_list(data, "entries", limit=limit, offset=offset)


async def get_backup_snapshot_metadata(
    snapshot_id: str,
    destination_id: StrictInt,
    ctx: Context = None,
) -> dict:
    """Get a snapshot's redacted metadata layout."""
    snap_id = _require_non_empty_str(snapshot_id, "snapshot_id")
    dest_id = _require_positive_int(destination_id, "destination_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        f"/api/backup/snapshots/{encode_path(snap_id)}/metadata",
        params={"destinationId": dest_id},
    )
    return _redact_backup_payload(data)


async def dump_backup_snapshot_file(
    snapshot_id: str,
    destination_id: StrictInt,
    path: str,
    ctx: Context = None,
    file_type: str | None = None,
    max_bytes: StrictInt = _DEFAULT_DUMP_MAX_BYTES,
) -> dict:
    """Read a single file out of a restic snapshot with strict byte bounds and automatic secret redaction.

    Streams up to max_bytes (default 32 KB, max 256 KB) without buffering large files in memory.
    """
    snap_id = _require_non_empty_str(snapshot_id, "snapshot_id")
    dest_id = _require_positive_int(destination_id, "destination_id")
    cleaned_path = _require_non_empty_str(path, "path")
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes < 1
        or max_bytes > _MAX_DUMP_BYTES
    ):
        raise ValueError(
            f"Invalid 'max_bytes' value {max_bytes!r}: must be an integer between 1 and {_MAX_DUMP_BYTES}."
        )

    params: dict[str, Any] = {"destinationId": dest_id, "path": cleaned_path}
    if file_type is not None and file_type.strip():
        params["type"] = file_type.strip()

    client = ctx.request_context.lifespan_context["dockhand"]
    raw, truncated, _ = await client.download_bytes(
        f"/api/backup/snapshots/{encode_path(snap_id)}/dump",
        params=params,
        max_bytes=max_bytes,
    )
    text = raw.decode("utf-8", errors="replace")
    lower_path = cleaned_path.lower()
    if lower_path.endswith(_SENSITIVE_FILE_EXTENSIONS) or "/.env" in lower_path or lower_path == ".env":
        text = redact_env_text(text) or ""

    result: dict[str, Any] = {
        "path": cleaned_path,
        "truncated": truncated,
        "bytesReturned": len(raw),
        "content": text,
    }
    if truncated:
        result["maxBytes"] = max_bytes
    return result


async def diff_backup_snapshots(
    destination_id: StrictInt,
    snapshot_a: str,
    snapshot_b: str,
    ctx: Context = None,
    limit: StrictInt = 100,
    offset: StrictInt = 0,
) -> list | dict:
    """Diff two restic snapshots' file trees (added/changed/removed), paginated to bound token output."""
    dest_id = _require_positive_int(destination_id, "destination_id")
    snap_a = _require_non_empty_str(snapshot_a, "snapshot_a")
    snap_b = _require_non_empty_str(snapshot_b, "snapshot_b")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")

    client = ctx.request_context.lifespan_context["dockhand"]
    data = await client.get(
        "/api/backup/snapshots/diff",
        params={"destinationId": dest_id, "snapshotA": snap_a, "snapshotB": snap_b},
    )
    return _paginate_nested_list(data, "changes", limit=limit, offset=offset)


# ── Restore & Stack Helpers ──────────────────────────────────────────────


async def get_backup_instance_id(ctx: Context = None) -> dict:
    """Get this Dockhand install's stable backup instance ID (distinguishes own snapshots from foreign orphans)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/backup/instance")


async def get_backup_stack_path(
    target: str,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """Preview where a stack's directory will be captured from on the host without running a backup."""
    cleaned_target = _require_non_empty_str(target, "target")
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    return await client.get("/api/backup/stack-path", params={"target": cleaned_target, "env": env_id})


async def list_backup_stack_dir(
    target: str,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
    limit: StrictInt = 100,
    offset: StrictInt = 0,
) -> list | dict:
    """Probe the target host and list the contents of a stack's directory for backup selection (paginated)."""
    cleaned_target = _require_non_empty_str(target, "target")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")

    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    data = await client.get(
        "/api/backup/stack-dir-listing",
        params={"target": cleaned_target, "env": env_id},
    )
    return _paginate_nested_list(data, "entries", limit=limit, offset=offset)


async def preview_backup_restore(
    destination_id: StrictInt,
    snapshot_id: str,
    ctx: Context = None,
    mode: str | None = None,
    target_type: str | None = None,
    target_name: str | None = None,
    target_path: str | None = None,
    environment_id: StrictInt | None = None,
    target_env_id: StrictInt | None = None,
    volumes: list[str] | None = None,
    volume_destinations: dict[str, Any] | None = None,
    include_targets: bool | None = None,
    skip_stack_files: bool | None = None,
    merge_stack_files: bool | None = None,
    post_restore: str | None = None,
) -> dict:
    """Preview what a backup restore would write (resolved targets and volume/stack contents) without mutating files."""
    body: dict[str, Any] = {
        "destinationId": _require_positive_int(destination_id, "destination_id"),
        "snapshotId": _require_non_empty_str(snapshot_id, "snapshot_id"),
    }
    if target_type is not None:
        body["targetType"] = _validate_target_type(target_type)
    for api_key, val in (
        ("mode", mode),
        ("targetName", target_name),
        ("targetPath", target_path),
        ("environmentId", environment_id),
        ("targetEnvId", target_env_id),
        ("volumes", volumes),
        ("volumeDestinations", volume_destinations),
        ("includeTargets", include_targets),
        ("skipStackFiles", skip_stack_files),
        ("mergeStackFiles", merge_stack_files),
        ("postRestore", post_restore),
    ):
        if val is not None:
            body[api_key] = val
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post("/api/backup/restore/preview", json=body)
    return _redact_backup_payload(res)


async def restore_backup(
    destination_id: StrictInt,
    snapshot_id: str,
    ctx: Context = None,
    mode: str | None = None,
    target_type: str | None = None,
    target_name: str | None = None,
    target_path: str | None = None,
    environment_id: StrictInt | None = None,
    volumes: list[str] | None = None,
    volume_destinations: dict[str, Any] | None = None,
    confirm_overwrite: bool = False,
    restore_secrets: bool | None = None,
    keep_git_link: bool | None = None,
    skip_stack_files: bool | None = None,
    post_restore: str | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Restore a backup snapshot in-place or to a new location (SSE stream).

    Can overwrite existing container volumes and stack files when confirm_overwrite=True.
    """
    body: dict[str, Any] = {
        "destinationId": _require_positive_int(destination_id, "destination_id"),
        "snapshotId": _require_non_empty_str(snapshot_id, "snapshot_id"),
        "confirmOverwrite": confirm_overwrite,
    }
    if target_type is not None:
        body["targetType"] = _validate_target_type(target_type)
    for api_key, val in (
        ("mode", mode),
        ("targetName", target_name),
        ("targetPath", target_path),
        ("environmentId", environment_id),
        ("volumes", volumes),
        ("volumeDestinations", volume_destinations),
        ("restoreSecrets", restore_secrets),
        ("keepGitLink", keep_git_link),
        ("skipStackFiles", skip_stack_files),
        ("postRestore", post_restore),
    ):
        if val is not None:
            body[api_key] = val
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post_sse("/api/backup/restore", json=body)


async def stop_backup_restore(
    ctx: Context = None,
    snapshot_id: str | None = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Cancel a running backup restore (specific snapshot_id, or all restore helpers when omitted)."""
    body: dict[str, Any] = {}
    if snapshot_id is not None and snapshot_id.strip():
        body["snapshotId"] = snapshot_id.strip()
    if environment_id is not None:
        body["environmentId"] = _require_positive_int(environment_id, "environment_id")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/backup/restore/stop", json=body)


def register_backup_tools(mcp: FastMCP) -> None:
    # Destinations
    mcp.add_tool(list_backup_destinations)
    mcp.add_tool(get_backup_destination)
    mcp.add_tool(create_backup_destination)
    mcp.add_tool(update_backup_destination)
    mcp.add_tool(delete_backup_destination)
    mcp.add_tool(init_backup_destination)
    mcp.add_tool(test_backup_destination)
    mcp.add_tool(verify_backup_destination)
    mcp.add_tool(run_backup_destination_task)
    mcp.add_tool(rotate_backup_destination_key)
    # Configs
    mcp.add_tool(list_backup_configs)
    mcp.add_tool(get_backup_config)
    mcp.add_tool(create_backup_config)
    mcp.add_tool(update_backup_config)
    mcp.add_tool(delete_backup_config)
    mcp.add_tool(run_backup_config)
    mcp.add_tool(stop_backup_config)
    # Snapshots
    mcp.add_tool(list_backup_snapshots)
    mcp.add_tool(delete_backup_snapshot)
    mcp.add_tool(batch_delete_backup_snapshots)
    mcp.add_tool(browse_backup_snapshot)
    mcp.add_tool(get_backup_snapshot_metadata)
    mcp.add_tool(dump_backup_snapshot_file)
    mcp.add_tool(diff_backup_snapshots)
    # Restore & Helpers
    mcp.add_tool(get_backup_instance_id)
    mcp.add_tool(get_backup_stack_path)
    mcp.add_tool(list_backup_stack_dir)
    mcp.add_tool(preview_backup_restore)
    mcp.add_tool(restore_backup)
    mcp.add_tool(stop_backup_restore)
