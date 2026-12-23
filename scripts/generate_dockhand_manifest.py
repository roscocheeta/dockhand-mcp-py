#!/usr/bin/env python3
"""
Generate a machine-readable API contract manifest from Finsys/dockhand's
SvelteKit route handlers (src/routes/api/**/+server.ts).

Pure Python (no Node.js required). Supports:
  - Generating from a local checkout (--repo-dir) or a git tag (--tag v1.0.62)
  - Writing deterministic JSON (--output tests/fixtures/dockhand/upstream_manifest.json)
  - Diffing against a committed manifest (--diff tests/fixtures/dockhand/upstream_manifest.json)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# Documented pass-through endpoints that accept arbitrary user/settings keys.
ARBITRARY_BODY_ROUTES: set[tuple[str, str]] = {
    ("POST", "/api/settings/general"),
    ("PUT", "/api/settings/general"),
    ("PUT", "/api/preferences"),
    ("PUT", "/api/profile/preferences"),
    ("POST", "/api/preferences"),
    ("PUT", "/api/preferences/sidebar"),
    ("POST", "/api/settings/scanner"),
    ("PUT", "/api/settings/scanner"),
    ("PUT", "/api/schedules/settings"),
    ("PUT", "/api/environments/[id]/image-prune"),
    ("PUT", "/api/environments/[id]/build-cache-prune"),
    ("POST", "/api/environments/[id]/build-cache-prune"),
    ("PUT", "/api/environments/[id]/update-check"),
    ("PUT", "/api/environments/[id]/report-settings"),
    ("PUT", "/api/environments/[id]/disk-warning"),
    ("POST", "/api/environments/[id]/notifications"),
    ("PUT", "/api/environments/[id]/notifications/[notifId]"),
    ("POST", "/api/notifications"),
    ("PUT", "/api/notifications/[id]"),
    ("POST", "/api/config-sets"),
    ("PUT", "/api/config-sets/[id]"),
    ("POST", "/api/backup/configs"),
    ("PUT", "/api/backup/configs/[id]"),
    ("POST", "/api/backup/destinations"),
    ("PUT", "/api/backup/destinations/[id]"),
    ("POST", "/api/secrets/providers"),
    ("PUT", "/api/secrets/providers/[id]"),
    ("POST", "/api/roles"),
    ("PUT", "/api/roles/[id]"),
    ("POST", "/api/auth/roles"),
    ("PUT", "/api/auth/roles/[id]"),
    ("POST", "/api/environments"),
    ("PUT", "/api/environments/[id]"),
    ("POST", "/api/git/stacks"),
    ("PUT", "/api/git/stacks/[id]"),
    ("POST", "/api/git/repositories"),
    ("PUT", "/api/git/repositories/[id]"),
    ("POST", "/api/git/credentials"),
    ("PUT", "/api/git/credentials/[id]"),
    ("POST", "/api/containers/[id]/update-runtime"),
    ("PUT", "/api/containers/[id]/schedules"),
}

_EXPORT_RE = re.compile(
    r"export\s+(?:const|async\s+function)\s+(GET|POST|PUT|PATCH|DELETE)\b"
)
_QUERY_OPENAPI_RE = re.compile(
    r"^\s*\*?\s*query:\s*([A-Za-z0-9_.-]+)(?::([^\s]+))?"
)
_BODY_OPENAPI_RE = re.compile(r"^\s*\*?\s*body:\s*(.+)$")
_SEARCH_PARAM_RE = re.compile(r"searchParams\.get(?:All)?\(\s*['\"]([A-Za-z0-9_.-]+)['\"]\s*\)")
_REQ_ENV_RE = re.compile(r"\b(?:requireEnvId|getEnvId|parseEnvId)\s*\(")
_BODY_PROP_RE = re.compile(r"\b(?:body|data|payload)\.([A-Za-z_][A-Za-z0-9_]*)")
_BODY_DESTRUCT_RE = re.compile(
    r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:body|data|payload|await\s+request\.json\(\))"
)
_TOP_LEVEL_KEY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^,}]+)")


def _parse_top_level_object_fields(spec: str) -> tuple[set[str], set[str], bool]:
    """Parse top-level keys from an @openapi body spec like '{name:string!, image:string!, ports:{}}'."""
    required: set[str] = set()
    optional: set[str] = set()
    spec = spec.strip()
    if spec in ("{}", "object", "any", "record", "Record<string, any>"):
        return required, optional, True
    if not spec.startswith("{"):
        return required, optional, False

    # Walk balanced braces/brackets/angles to extract only depth-1 entries.
    depth = 0
    buf: list[str] = []
    entries: list[str] = []
    for ch in spec[1:]:
        if ch in "{[<":
            depth += 1
            buf.append(ch)
        elif ch in "}]>":
            if depth == 0 and ch == "}":
                break
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            entries.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        entries.append("".join(buf).strip())

    for entry in entries:
        if not entry or entry.startswith("..."):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\?)?\s*:\s*(.*)$", entry)
        if not m:
            continue
        key, opt_mark, val_type = m.group(1), m.group(2), m.group(3).strip()
        is_req = val_type.endswith("!") and not opt_mark
        if is_req:
            required.add(key)
        else:
            optional.add(key)

    return required, optional, False


def _extract_openapi_block(text: str, export_start: int) -> str:
    """Return the JSDoc comment block immediately preceding export_start, if any."""
    prefix = text[:export_start].rstrip()
    if not prefix.endswith("*/"):
        return ""
    start = prefix.rfind("/**")
    if start == -1:
        return ""
    block = prefix[start:]
    return block if "@openapi" in block else ""


def _parse_handler_file(route_template: str, content: str) -> list[dict[str, Any]]:
    matches = list(_EXPORT_RE.finditer(content))
    if not matches:
        return []

    routes: list[dict[str, Any]] = []
    for idx, m in enumerate(matches):
        method = m.group(1)
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(content)
        handler_src = content[start:end]
        openapi_block = _extract_openapi_block(content, start)

        req_query: set[str] = set()
        opt_query: set[str] = set()
        req_body: set[str] = set()
        opt_body: set[str] = set()
        allows_arbitrary = (method, route_template) in ARBITRARY_BODY_ROUTES

        # 1. Parse @openapi block
        for line in openapi_block.splitlines():
            qm = _QUERY_OPENAPI_RE.match(line)
            if qm:
                qname = qm.group(1)
                qtype = qm.group(2) or ""
                if qtype.endswith("!"):
                    req_query.add(qname)
                else:
                    opt_query.add(qname)
                continue
            bm = _BODY_OPENAPI_RE.match(line)
            if bm:
                r_b, o_b, arb = _parse_top_level_object_fields(bm.group(1))
                req_body.update(r_b)
                opt_body.update(o_b)
                if arb:
                    allows_arbitrary = True

        # 2. Supplement from TypeScript handler source
        for qm in _SEARCH_PARAM_RE.finditer(handler_src):
            qname = qm.group(1)
            if qname not in req_query:
                opt_query.add(qname)
        if _REQ_ENV_RE.search(handler_src) or "authorizeVulnAccess" in handler_src:
            if "env" not in req_query:
                opt_query.add("env")
        if "parseVulnerabilitiesQuery(" in handler_src:
            opt_query.update({"limit", "offset", "q", "severity", "image", "container", "stack", "sort", "dir"})

        if method in ("POST", "PUT", "PATCH", "DELETE"):
            for dm in _BODY_DESTRUCT_RE.finditer(handler_src):
                for part in dm.group(1).split(","):
                    part = part.strip()
                    if not part or part.startswith("..."):
                        if part.startswith("..."):
                            allows_arbitrary = True
                        continue
                    key = re.split(r"[:=\s]", part, maxsplit=1)[0].strip()
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key) and key not in req_body:
                        opt_body.add(key)
            for pm in _BODY_PROP_RE.finditer(handler_src):
                key = pm.group(1)
                if key not in req_body and key not in ("length", "map", "filter", "forEach", "keys", "values", "entries", "trim", "toString", "includes", "slice"):
                    opt_body.add(key)
            if "request.formData(" in handler_src:
                content_type = "multipart/form-data"
            elif "createJobResponse(" in handler_src or "text/event-stream" in handler_src:
                content_type = "text/event-stream"
            else:
                content_type = "application/json"
        else:
            if "text/event-stream" in handler_src or "createJobResponse(" in handler_src:
                content_type = "text/event-stream"
            elif "text/plain" in handler_src:
                content_type = "text/plain"
            elif "application/octet-stream" in handler_src:
                content_type = "application/octet-stream"
            else:
                content_type = "application/json"

        opt_query -= req_query
        opt_body -= req_body

        uses_jobs = (
            "createJobResponse(" in handler_src
            or "enqueueJob(" in handler_src
            or "createJob(" in handler_src
        )
        supports_sse = uses_jobs or "text/event-stream" in handler_src
        supports_env_error = "X-Dockhand-Env-Error" in handler_src

        routes.append(
            {
                "method": method,
                "route": route_template,
                "required_query": sorted(req_query),
                "optional_query": sorted(opt_query),
                "required_body": sorted(req_body),
                "optional_body": sorted(opt_body),
                "allows_arbitrary_body": allows_arbitrary,
                "uses_jobs": uses_jobs,
                "supports_sse": supports_sse,
                "supports_env_error": supports_env_error,
                "content_type": content_type,
            }
        )
    return routes


def generate_manifest(repo_dir: Path, version: str, source_commit: str) -> dict[str, Any]:
    api_root = repo_dir / "src" / "routes" / "api"
    if not api_root.is_dir():
        raise FileNotFoundError(f"Expected SvelteKit API routes directory at {api_root}")

    all_routes: list[dict[str, Any]] = []
    for server_file in sorted(api_root.rglob("+server.ts")):
        rel_dir = server_file.parent.relative_to(api_root).as_posix()
        route_template = "/api" if rel_dir == "." else f"/api/{rel_dir}"
        content = server_file.read_text(encoding="utf-8")
        all_routes.extend(_parse_handler_file(route_template, content))

    all_routes.sort(key=lambda r: (r["route"], METHODS.index(r["method"])))
    return {
        "dockhand_version": version,
        "source_commit": source_commit,
        "route_count": len(all_routes),
        "routes": all_routes,
    }


def _clone_tag(tag: str) -> tuple[Path, str]:
    tmp = Path(tempfile.mkdtemp(prefix="dockhand-manifest-"))
    subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            tag,
            "--filter=blob:none",
            "--sparse",
            "https://github.com/Finsys/dockhand.git",
            str(tmp),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(tmp), "sparse-checkout", "set", "src/routes/api"],
        check=True,
        capture_output=True,
        text=True,
    )
    sha = subprocess.check_output(["git", "-C", str(tmp), "rev-parse", "HEAD"], text=True).strip()
    return tmp, sha


def diff_manifests(old: dict[str, Any], new: dict[str, Any]) -> str:
    old_map = {(r["method"], r["route"]): r for r in old.get("routes", [])}
    new_map = {(r["method"], r["route"]): r for r in new.get("routes", [])}

    added = sorted(new_map.keys() - old_map.keys(), key=lambda x: (x[1], x[0]))
    removed = sorted(old_map.keys() - new_map.keys(), key=lambda x: (x[1], x[0]))
    changed: list[str] = []

    for key in sorted(old_map.keys() & new_map.keys(), key=lambda x: (x[1], x[0])):
        o, n = old_map[key], new_map[key]
        deltas: list[str] = []
        for field in ("required_query", "optional_query", "required_body", "optional_body"):
            oset, nset = set(o.get(field, [])), set(n.get(field, []))
            if oset != nset:
                plus = sorted(nset - oset)
                minus = sorted(oset - nset)
                parts = []
                if plus:
                    parts.append(f"+{plus}")
                if minus:
                    parts.append(f"-{minus}")
                deltas.append(f"{field}: {' '.join(parts)}")
        for flag in ("uses_jobs", "supports_sse", "supports_env_error"):
            if o.get(flag) != n.get(flag):
                deltas.append(f"{flag}: {o.get(flag)} -> {n.get(flag)}")
        if deltas:
            changed.append(f"- `{key[0]} {key[1]}`: " + "; ".join(deltas))

    lines: list[str] = [
        f"Manifest diff: `{old.get('dockhand_version', '?')}` -> `{new.get('dockhand_version', '?')}`",
        "",
    ]
    if added:
        lines.append(f"#### Added routes ({len(added)})")
        lines.extend(f"- `{m} {r}`" for m, r in added)
        lines.append("")
    if removed:
        lines.append(f"#### Removed routes ({len(removed)})")
        lines.extend(f"- `{m} {r}`" for m, r in removed)
        lines.append("")
    if changed:
        lines.append(f"#### Changed route contracts ({len(changed)})")
        lines.extend(changed)
        lines.append("")
    if not added and not removed and not changed:
        lines.append("_No API route or contract field changes detected._")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or diff Dockhand API contract manifest.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--repo-dir", type=Path, help="Path to local Finsys/dockhand checkout")
    group.add_argument("--tag", type=str, help="Git tag in Finsys/dockhand (e.g. v1.0.62)")
    parser.add_argument("--version", type=str, help="Version label (defaults to --tag or git describe)")
    parser.add_argument("--output", type=Path, help="Write manifest JSON to this path")
    parser.add_argument("--diff", type=Path, help="Compare generated manifest against an existing manifest JSON")
    args = parser.parse_args(argv)

    cleanup_dir: Path | None = None
    try:
        if args.tag:
            repo_dir, sha = _clone_tag(args.tag)
            cleanup_dir = repo_dir
            version = args.version or args.tag
        else:
            repo_dir = args.repo_dir
            sha = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
            version = args.version or subprocess.check_output(
                ["git", "-C", str(repo_dir), "describe", "--tags", "--always"], text=True
            ).strip()

        manifest = generate_manifest(repo_dir, version=version, source_commit=sha)

        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {manifest['route_count']} routes for {version} ({sha[:12]}) to {args.output}")

        if args.diff:
            old_manifest = json.loads(args.diff.read_text(encoding="utf-8"))
            print(diff_manifests(old_manifest, manifest))

        if not args.output and not args.diff:
            print(json.dumps(manifest, indent=2))
        return 0
    finally:
        if cleanup_dir and cleanup_dir.exists():
            shutil.rmtree(cleanup_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
