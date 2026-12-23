"""
Security and vulnerability scanning tools.
"""

import csv
import io
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from mcp.server.fastmcp import FastMCP, Context
from pydantic import StrictInt
from dockhand_mcp.utils import encode_path, validate_positive_int

_MAX_VULN_LIST_LIMIT = 500
_WINDOWS_RESERVED_STEMS = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})


_VALID_VULN_GROUP_BY = frozenset({"container", "image", "stack"})
_MAX_MULTI_ENV_IDS = 500
_VALID_EXPORT_FORMATS = frozenset({"csv", "json"})
_DEFAULT_INLINE_EXPORT_BYTES = 32_768
_MAX_INLINE_EXPORT_BYTES = 262_144
_MAX_FILE_EXPORT_BYTES = 50 * 1024 * 1024
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _clean_env_ctx(env_val: Any, ctx_val: Any) -> tuple[int | None, Any]:
    if env_val is not None and not isinstance(env_val, int):
        return None, env_val
    return env_val, ctx_val


async def _resolve_vuln_env_param(
    client: Any,
    environment_id: int | None,
    environment_ids: list[int] | None,
) -> int | str:
    """Resolve single or comma-separated multi-environment `env` param (Dockhand v1.0.61+)."""
    if environment_ids is not None:
        if environment_id is not None:
            raise ValueError("Specify either 'environment_id' or 'environment_ids', not both.")
        if not isinstance(environment_ids, list) or len(environment_ids) == 0:
            raise ValueError("'environment_ids' must be a non-empty list of non-negative integers.")
        if len(environment_ids) > _MAX_MULTI_ENV_IDS:
            raise ValueError(
                f"'environment_ids' cannot exceed {_MAX_MULTI_ENV_IDS} environments."
            )
        deduped: list[int] = []
        seen: set[int] = set()
        for raw_id in environment_ids:
            if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id < 0:
                raise ValueError(
                    f"Invalid environment ID {raw_id!r}: must be a non-negative integer."
                )
            if raw_id not in seen:
                seen.add(raw_id)
                deduped.append(raw_id)
        return deduped[0] if len(deduped) == 1 else ",".join(str(i) for i in deduped)
    return await client.resolve_environment_id(environment_id)


async def list_vulnerabilities(
    environment_id: int | None = None,
    ctx: Context = None,
    limit: int = 50,
    offset: int = 0,
    q: str | None = None,
    severity: str | None = None,
    image: str | None = None,
    container: str | None = None,
    stack: str | None = None,
    environment_ids: list[StrictInt] | None = None,
) -> dict:
    """List aggregated vulnerability findings for one or more environments with server-side filtering and pagination.

    Args:
        environment_id: Single environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        limit: Maximum number of findings to return (default: 50, to keep context compact).
        offset: Zero-based pagination offset (default: 0).
        q: Optional search query across CVE, package, or image.
        severity: Optional severity filter (e.g. 'critical', 'high', 'medium', 'low').
        image: Optional image name filter.
        container: Optional container name filter.
        stack: Optional stack name filter.
        environment_ids: Optional list of environment IDs to merge findings across (Dockhand v1.0.61+).
                         Mutually exclusive with environment_id.
    """
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    limit = validate_positive_int(limit, "limit", max_value=_MAX_VULN_LIST_LIMIT)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")

    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict[str, Any] = {
        "env": await _resolve_vuln_env_param(client, environment_id, environment_ids),
        "limit": limit,
        "offset": offset,
    }
    for key, val in (
        ("q", q),
        ("severity", severity),
        ("image", image),
        ("container", container),
        ("stack", stack),
    ):
        if val is not None and val.strip():
            params[key] = val.strip()

    return await client.get("/api/vulnerabilities", params=params)

async def get_vulnerability_count(
    environment_id: int | None = None,
    ctx: Context = None,
    group_by: str | None = None,
    environment_ids: list[StrictInt] | None = None,
) -> dict:
    """Get vulnerability counts for one or more environments, optionally grouped by container, image, or stack.

    Args:
        environment_id: Single environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        group_by: Optional grouping ('container', 'image', or 'stack') introduced in Dockhand v1.0.59.
                  Single-environment only; cannot be combined with multiple environment_ids.
                  When omitted, returns total, severity summary, and filter options.
                  When set, returns {'groupBy': ..., 'groups': [...]} sorted most severe first.
        environment_ids: Optional list of environment IDs to sum counts and union filter options across (Dockhand v1.0.61+).
                         Mutually exclusive with environment_id.
    """
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    params: dict[str, Any] = {}
    if group_by is not None:
        normalized = group_by.strip().lower()
        if normalized not in _VALID_VULN_GROUP_BY:
            raise ValueError(
                f"Invalid group_by {group_by!r}; expected one of {sorted(_VALID_VULN_GROUP_BY)}."
            )
        params["groupBy"] = normalized

    client = ctx.request_context.lifespan_context["dockhand"]
    env_param = await _resolve_vuln_env_param(client, environment_id, environment_ids)
    if group_by is not None and isinstance(env_param, str):
        raise ValueError(
            "'group_by' is only supported for a single environment (Dockhand v1.0.61)."
        )
    params["env"] = env_param
    return await client.get("/api/vulnerabilities/count", params=params)

async def scan_all_vulnerabilities(
    environment_id: int | None = None,
    ctx: Context = None,
    environment_ids: list[StrictInt] | None = None,
) -> dict:
    """Trigger a vulnerability scan across all images in one or more environments (SSE stream).

    Args:
        environment_id: Single environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        environment_ids: Optional list of environment IDs to scan across (Dockhand v1.0.61+).
                         Mutually exclusive with environment_id.
    """
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    client = ctx.request_context.lifespan_context["dockhand"]
    env_param = await _resolve_vuln_env_param(client, environment_id, environment_ids)
    return await client.post_sse("/api/vulnerabilities/scan-all", params={"env": env_param})

async def list_image_scans(
    image_id: str,
    ctx: Context = None,
    environment_id: int | None = None,
    scanner: str | None = None,
) -> dict:
    """Return the latest cached vulnerability scan result for an image (not full scan history)."""
    if isinstance(image_id, int):
        environment_id, image_id, ctx = image_id, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict = {
        "image": image_id,
        "env": await client.resolve_environment_id(environment_id),
    }
    if scanner is not None:
        params["scanner"] = scanner
    return await client.get("/api/images/scan", params=params)

async def scan_image(
    image_name: str, 
    ctx: Context = None,
    environment_id: int | None = None, 
    scanner: str | None = None,
) -> dict:
    """Run vulnerability scan on a Docker image using Grype or Trivy.
    
    Args:
        image_name: Image name or ID to scan (e.g., 'nginx:latest' or sha256).
        ctx: FastMCP Context.
        environment_id: Environment ID containing the image (optional; defaults to active environment).
        scanner: Force specific scanner ('grype' or 'trivy'). If not specified, uses environment settings.
    """
    if isinstance(image_name, int):
        environment_id, image_name, ctx = image_name, str(ctx), environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    body = {"imageName": image_name}
    if scanner is not None:
        body["scanner"] = scanner
        
    return await client.post("/api/images/scan", json=body, params={"env": await client.resolve_environment_id(environment_id)})

def _sanitize_export_filename(
    raw_name: str | None,
    content_disposition: str | None,
    fmt: str,
) -> str:
    """Validate an explicit filename or derive a safe basename from Content-Disposition."""
    if raw_name is not None:
        cleaned = raw_name.strip()
        if (
            not cleaned
            or "/" in cleaned
            or "\\" in cleaned
            or ".." in cleaned
            or cleaned.startswith(".")
            or not _SAFE_FILENAME_RE.match(cleaned)
            or Path(cleaned).stem.lower() in _WINDOWS_RESERVED_STEMS
        ):
            raise ValueError(
                f"Invalid filename {raw_name!r}: must be a simple, non-reserved filename using only letters, digits, '.', '_', or '-'."
            )
        if not cleaned.lower().endswith(f".{fmt}"):
            cleaned = f"{cleaned}.{fmt}"
        return cleaned

    match = re.search(r'filename="?([^";\r\n]+)"?', content_disposition or "")
    if match:
        candidate = Path(match.group(1).strip()).name
        candidate = re.sub(r"[^A-Za-z0-9._-]", "_", candidate).lstrip(".")
        if candidate and ".." not in candidate and Path(candidate).stem.lower() not in _WINDOWS_RESERVED_STEMS:
            if not candidate.lower().endswith(f".{fmt}"):
                candidate = f"{candidate}.{fmt}"
            return candidate

    return f"vulnerabilities-export.{fmt}"


def _resolve_export_target(export_dir_raw: str, safe_name: str) -> Path:
    """Resolve and strictly confine an export file path inside DOCKHAND_EXPORT_DIR."""
    export_dir_path = Path(export_dir_raw)
    if not export_dir_path.is_absolute():
        raise ValueError(
            f"Invalid DOCKHAND_EXPORT_DIR {export_dir_raw!r}: must be an absolute directory path."
        )
    export_root = export_dir_path.resolve(strict=False)
    export_root.mkdir(parents=True, exist_ok=True)
    target = export_root / safe_name
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {safe_name}")
    resolved_target = target.resolve(strict=False)
    if not resolved_target.is_relative_to(export_root) or resolved_target == export_root:
        raise ValueError(f"Resolved export path escapes DOCKHAND_EXPORT_DIR: {safe_name}")
    return resolved_target


def _count_export_rows(raw: bytes, fmt: str) -> int | None:
    """Count exported vulnerability rows without raising on malformed payloads."""
    text = raw.decode("utf-8", errors="replace")
    if fmt == "csv":
        row_total = sum(1 for _ in csv.reader(io.StringIO(text)))
        return max(0, row_total - 1)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
        return len(parsed["findings"])
    return None


async def export_vulnerabilities(
    environment_id: int | None = None,
    ctx: Context = None,
    format: str = "csv",
    q: str | None = None,
    severity: str | None = None,
    image: str | None = None,
    container: str | None = None,
    stack: str | None = None,
    environment_ids: list[StrictInt] | None = None,
    save_to_file: bool = False,
    filename: str | None = None,
    max_bytes: StrictInt = _DEFAULT_INLINE_EXPORT_BYTES,
) -> dict:
    """Export filtered vulnerability findings as CSV or JSON (Dockhand v1.0.61+).

    By default (save_to_file=False), returns content inline up to max_bytes (default 32 KB)
    to protect LLM context windows. To export full unfiltered datasets to disk with minimal
    token usage, configure DOCKHAND_EXPORT_DIR on the MCP server and pass save_to_file=True.

    Args:
        environment_id: Single environment ID (optional, auto-resolves to default).
        ctx: FastMCP Context.
        format: Export format: 'csv' (default) or 'json'.
        q: Optional search query across CVE, package, or image.
        severity: Optional severity filter (e.g. 'critical', 'high', 'medium', 'low').
        image: Optional image name filter.
        container: Optional container name filter.
        stack: Optional stack name filter.
        environment_ids: Optional list of environment IDs to merge across (mutually exclusive with environment_id).
        save_to_file: If True, stream the full export into DOCKHAND_EXPORT_DIR and return file metadata only.
        filename: Optional output filename (basename only) when save_to_file=True.
        max_bytes: Inline byte cap when save_to_file=False (default: 32768, max: 262144).
    """
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    fmt = format.strip().lower()
    if fmt not in _VALID_EXPORT_FORMATS:
        raise ValueError(
            f"Invalid format {format!r}; expected one of {sorted(_VALID_EXPORT_FORMATS)}."
        )
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes < 1
        or max_bytes > _MAX_INLINE_EXPORT_BYTES
    ):
        raise ValueError(
            f"Invalid 'max_bytes' value {max_bytes!r}: must be an integer between 1 and {_MAX_INLINE_EXPORT_BYTES}."
        )
    if filename is not None and not save_to_file:
        raise ValueError("'filename' can only be specified when save_to_file=True.")

    client = ctx.request_context.lifespan_context["dockhand"]
    export_dir_raw = ""
    if save_to_file:
        if client._read_only:
            raise ValueError(
                "Cannot save exports to disk while DOCKHAND_READ_ONLY is enabled; use save_to_file=False for bounded inline export."
            )
        export_dir_raw = os.environ.get("DOCKHAND_EXPORT_DIR", "").strip()
        if not export_dir_raw:
            raise ValueError(
                "File export requires DOCKHAND_EXPORT_DIR to be configured on the MCP server."
            )
        if not Path(export_dir_raw).is_absolute():
            raise ValueError(
                f"Invalid DOCKHAND_EXPORT_DIR {export_dir_raw!r}: must be an absolute directory path."
            )
        if filename is not None:
            _sanitize_export_filename(filename, None, fmt)

    params: dict[str, Any] = {
        "env": await _resolve_vuln_env_param(client, environment_id, environment_ids),
        "format": fmt,
    }
    for key, val in (
        ("q", q),
        ("severity", severity),
        ("image", image),
        ("container", container),
        ("stack", stack),
    ):
        if val is not None and val.strip():
            params[key] = val.strip()

    if save_to_file:
        export_root = Path(export_dir_raw).resolve(strict=False)
        export_root.mkdir(parents=True, exist_ok=True)
        written_bytes = 0
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=export_root,
                prefix=".dockhand-export-",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)

                def _write_chunk(chunk: bytes) -> None:
                    nonlocal written_bytes
                    tmp_file.write(chunk)
                    written_bytes += len(chunk)

                _, truncated, headers = await client.download_bytes(
                    "/api/vulnerabilities/export",
                    params=params,
                    max_bytes=_MAX_FILE_EXPORT_BYTES,
                    on_chunk=_write_chunk,
                )

            if truncated:
                raise ValueError(
                    f"Export exceeded maximum file size limit ({_MAX_FILE_EXPORT_BYTES} bytes); narrow filters before exporting."
                )
            safe_name = _sanitize_export_filename(filename, headers.get("content-disposition"), fmt)
            target = _resolve_export_target(export_dir_raw, safe_name)
            os.replace(tmp_path, target)
            tmp_path = None
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

        return {
            "saved": True,
            "path": str(target),
            "filename": safe_name,
            "format": fmt,
            "bytes": written_bytes,
        }

    raw, truncated, _ = await client.download_bytes(
        "/api/vulnerabilities/export",
        params=params,
        max_bytes=max_bytes,
    )

    text = raw.decode("utf-8", errors="replace")
    if not truncated:
        return {
            "format": fmt,
            "truncated": False,
            "bytes": len(raw),
            "rows": _count_export_rows(raw, fmt),
            "content": text,
        }

    preview = text.rsplit("\n", 1)[0] if (fmt == "csv" and "\n" in text) else text
    return {
        "format": fmt,
        "truncated": True,
        "bytesReturned": len(raw),
        "maxBytes": max_bytes,
        "preview": preview,
        "hint": (
            "Export exceeded max_bytes. Narrow filters (severity, image, container, stack, q), "
            "use list_vulnerabilities pagination, or set save_to_file=True with DOCKHAND_EXPORT_DIR configured."
        ),
    }


async def get_scanner_settings(
    environment_id: int | None = None,
    ctx: Context = None,
    check_updates: bool = False,
    settings_only: bool = True,
) -> dict:
    """Get vulnerability scanner settings (Grype/Trivy) for an environment. Defaults settings_only=True for compact output."""
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict[str, Any] = {
        "env": await client.resolve_environment_id(environment_id),
        "settingsOnly": "true" if settings_only else "false",
    }
    if check_updates:
        params["checkUpdates"] = "true"
    return await client.get("/api/settings/scanner", params=params)


async def update_scanner_settings(
    ctx: Context = None,
    environment_id: int | None = None,
    scanner: str | None = None,
    grype_args: str | None = None,
    trivy_args: str | None = None,
    grype_image: str | None = None,
    trivy_image: str | None = None,
) -> dict:
    """Save vulnerability scanner settings (Grype/Trivy) for an environment."""
    client = ctx.request_context.lifespan_context["dockhand"]
    env_id = await client.resolve_environment_id(environment_id)
    body: dict[str, Any] = {"envId": env_id}
    for api_key, val in (
        ("scanner", scanner),
        ("grypeArgs", grype_args),
        ("trivyArgs", trivy_args),
        ("grypeImage", grype_image),
        ("trivyImage", trivy_image),
    ):
        if val is not None:
            body[api_key] = val
    if len(body) == 1:
        raise ValueError("At least one scanner setting must be provided.")
    return await client.post("/api/settings/scanner", json=body)


async def reset_scanner(
    environment_id: int | None = None,
    ctx: Context = None,
    scanner: str | None = None,
    remove_images: bool = False,
) -> dict:
    """⚠️ DESTRUCTIVE: Clean up vulnerability scanner DB volumes and optionally remove scanner images."""
    environment_id, ctx = _clean_env_ctx(environment_id, ctx)
    client = ctx.request_context.lifespan_context["dockhand"]
    params: dict[str, Any] = {
        "env": await client.resolve_environment_id(environment_id),
        "removeImages": "true" if remove_images else "false",
    }
    if scanner is not None and scanner.strip():
        params["scanner"] = scanner.strip().lower()
    return await client.delete("/api/settings/scanner", params=params)


async def clear_scanner_cache(ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Clear vulnerability scanner caches across local and remote environments."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete("/api/settings/scanner/cache")


def register_security_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_vulnerabilities)
    mcp.add_tool(get_vulnerability_count)
    mcp.add_tool(scan_all_vulnerabilities)
    mcp.add_tool(list_image_scans)
    mcp.add_tool(scan_image)
    mcp.add_tool(export_vulnerabilities)
    mcp.add_tool(get_scanner_settings)
    mcp.add_tool(update_scanner_settings)
    mcp.add_tool(reset_scanner)
    mcp.add_tool(clear_scanner_cache)
