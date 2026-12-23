"""Formatting, truncation, compaction, and pagination helpers for Dockhand responses."""

import json
from typing import Any

from .redaction import (
    _redact_cmd_args,
    filter_labels,
    redact_env_secrets,
    redact_env_text,
    redact_sensitive_dict,
)


def truncate_id(id_str: str | None) -> str | None:
    """Truncate a Docker SHA256 ID to 12 characters."""
    if not id_str:
        return id_str
    if id_str.startswith("sha256:"):
        id_str = id_str[7:]
    return id_str[:12] if len(id_str) > 12 else id_str


def strip_nulls(data: Any) -> Any:
    """Recursively remove None values and empty lists/dicts to save tokens."""
    if isinstance(data, dict):
        return {
            k: strip_nulls(v)
            for k, v in data.items()
            if v is not None and v != [] and v != {}
        }
    elif isinstance(data, list):
        return [strip_nulls(v) for v in data if v is not None and v != [] and v != {}]
    return data


def truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate text to at most max_bytes UTF-8 bytes without leaving an incomplete character."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def redact_and_truncate(text: str, max_bytes: int) -> tuple[str, bool]:
    """Redact secrets from text before truncating to max_bytes UTF-8 bytes."""
    cleaned = redact_env_text(text) or ""
    return truncate_utf8_bytes(cleaned, max_bytes)


def extract_streamed_text(raw: bytes, headers: dict[str, str], stream_truncated: bool) -> str:
    """Decode streamed file bytes, safely unwrapping JSON {'content': ...} envelopes even when truncated."""
    text = raw.decode("utf-8", errors="replace")
    content_type = headers.get("content-type", "")
    if "application/json" not in content_type:
        return text
    if not stream_truncated:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and "content" in parsed:
                return str(parsed.get("content") or "")
            if isinstance(parsed, str):
                return parsed
            if isinstance(parsed, (dict, list)):
                return json.dumps(redact_sensitive_dict(parsed), indent=2)
        except (ValueError, TypeError):
            pass
    idx = text.find('"content"')
    if idx != -1:
        colon = text.find(":", idx + 9)
        if colon != -1:
            rest = text[colon + 1 :].lstrip()
            if rest.startswith('"'):
                body = rest[1:]
                body = (
                    body.replace("\\r\\n", "\n")
                    .replace("\\n", "\n")
                    .replace("\\r", "\r")
                    .replace("\\t", "\t")
                    .replace('\\"', '"')
                    .replace("\\\\", "\\")
                )
                return body
    return text


def clean_container_inspect(c: dict) -> dict:
    """Deeply clean a container inspect payload for get_container and inspect_container."""
    c = strip_nulls(c)
    if isinstance(c, dict):
        if "Id" in c:
            c["Id"] = truncate_id(c["Id"])
        elif "id" in c:
            c["id"] = truncate_id(c["id"])

        if "Image" in c and isinstance(c["Image"], str) and c["Image"].startswith("sha256:"):
            c["Image"] = truncate_id(c["Image"])
        elif "image" in c and isinstance(c["image"], str) and c["image"].startswith("sha256:"):
            c["image"] = truncate_id(c["image"])

        if "Config" in c and isinstance(c["Config"], dict):
            if "Labels" in c["Config"]:
                c["Config"]["Labels"] = filter_labels(c["Config"]["Labels"])
            if "Env" in c["Config"]:
                c["Config"]["Env"] = redact_env_secrets(c["Config"]["Env"])
            if isinstance(c["Config"].get("Cmd"), list):
                c["Config"]["Cmd"] = _redact_cmd_args(c["Config"]["Cmd"])
            if isinstance(c["Config"].get("Entrypoint"), list):
                c["Config"]["Entrypoint"] = _redact_cmd_args(c["Config"]["Entrypoint"])
        elif "config" in c and isinstance(c["config"], dict):
            if "labels" in c["config"]:
                c["config"]["labels"] = filter_labels(c["config"]["labels"])
            if "env" in c["config"]:
                c["config"]["env"] = redact_env_secrets(c["config"]["env"])
            if isinstance(c["config"].get("cmd"), list):
                c["config"]["cmd"] = _redact_cmd_args(c["config"]["cmd"])
            if isinstance(c["config"].get("entrypoint"), list):
                c["config"]["entrypoint"] = _redact_cmd_args(c["config"]["entrypoint"])
    return c


def compact_container_inspect(c: dict) -> dict:
    """Extract essential runtime info, omitting bulky Docker engine internals to save tokens."""
    if not isinstance(c, dict):
        return c

    c = clean_container_inspect(c)
    res: dict[str, Any] = {
        "Id": truncate_id(c.get("Id") or c.get("id")),
        "Name": (c.get("Name") or c.get("name") or "").lstrip("/"),
        "Image": truncate_id(c.get("Image") or c.get("image")),
        "Created": c.get("Created") or c.get("created"),
        "State": c.get("State") or c.get("state"),
        "Status": c.get("Status") or c.get("status"),
        "RestartCount": c.get("RestartCount") or c.get("restartCount"),
    }

    cfg = c.get("Config") or c.get("config") or {}
    if isinstance(cfg, dict):
        res["Config"] = {
            "Image": cfg.get("Image") or cfg.get("image"),
            "Env": redact_env_secrets(cfg.get("Env") or cfg.get("env")),
            "Cmd": cfg.get("Cmd") or cfg.get("cmd"),
            "WorkingDir": cfg.get("WorkingDir") or cfg.get("workingDir"),
        }
        labels = filter_labels(cfg.get("Labels") or cfg.get("labels"))
        if labels:
            res["Config"]["Labels"] = labels

    hc = c.get("HostConfig") or c.get("hostConfig") or {}
    if isinstance(hc, dict):
        res["HostConfig"] = {
            "RestartPolicy": hc.get("RestartPolicy") or hc.get("restartPolicy"),
            "PortBindings": hc.get("PortBindings") or hc.get("portBindings"),
            "AutoRemove": hc.get("AutoRemove") or hc.get("autoRemove"),
        }

    mounts = c.get("Mounts") or c.get("mounts")
    if isinstance(mounts, list):
        res["Mounts"] = [
            {
                "Type": m.get("Type") or m.get("type"),
                "Source": m.get("Source") or m.get("source"),
                "Destination": m.get("Destination") or m.get("destination"),
                "Mode": m.get("Mode") or m.get("mode"),
                "RW": m.get("RW") or m.get("rw"),
            }
            for m in mounts
            if isinstance(m, dict)
        ]

    ns = c.get("NetworkSettings") or c.get("networkSettings") or {}
    if isinstance(ns, dict):
        nets = ns.get("Networks") or ns.get("networks") or {}
        res["NetworkSettings"] = {
            "Ports": ns.get("Ports") or ns.get("ports"),
            "Networks": {
                net_name: {
                    "IPAddress": net_info.get("IPAddress") or net_info.get("ipAddress"),
                    "Gateway": net_info.get("Gateway") or net_info.get("gateway"),
                    "Aliases": net_info.get("Aliases") or net_info.get("aliases"),
                }
                for net_name, net_info in nets.items()
                if isinstance(net_info, dict)
            },
        }

    return strip_nulls(res)


def paginate_items(
    items: list[Any],
    limit: int | None = None,
    offset: int = 0,
) -> list[Any] | dict[str, Any]:
    """Paginate a list of items using optional limit and offset."""
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"Invalid 'offset' value {offset!r}: must be a non-negative integer.")
    if limit is None:
        return items[offset:] if offset > 0 else items
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"Invalid 'limit' value {limit!r}: must be a positive integer (>= 1).")

    total = len(items)
    sliced = items[offset : offset + limit]
    return {
        "items": sliced,
        "total": total,
        "limit": limit,
        "offset": offset,
        "hasMore": (offset + len(sliced)) < total,
    }
