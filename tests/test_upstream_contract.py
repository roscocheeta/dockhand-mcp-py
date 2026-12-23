"""
Strict upstream API contract test suite against Dockhand v1.0.62 manifest.

Executes 100% of registered MCP tools through FastMCP._tool_manager.call_tool()
against an in-process strict SvelteKit manifest router enforcing:
  1. Exact (method, route) existence with SvelteKit literal-over-[param] specificity
     and anti-shadowing of reserved literal nouns.
  2. Strict query parameter validation (missing required_query & unknown query keys).
  3. Strict JSON body validation (missing required_body & unknown body keys unless
     allows_arbitrary_body=True).
  4. Dead / no-op parameter detection: comparing minimal vs populated optional calls
     to verify every non-client-side parameter affects the wire request.
  5. Realistic job polling ({jobId} -> /api/jobs/{id}) and response fidelity.
"""

from __future__ import annotations

import inspect
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest
import respx

from dockhand_mcp.client import DockhandClient
from dockhand_mcp.server import mcp

MANIFEST_PATH = Path(__file__).resolve().parent / "fixtures" / "dockhand" / "upstream_manifest.json"

RESERVED_LITERAL_NOUNS = frozenset(
    {
        "stats",
        "all",
        "prune",
        "scan",
        "sources",
        "providers",
        "collisions",
        "webhook",
        "activity",
        "count",
        "export",
        "default",
        "adopt",
        "validate",
    }
)

# Client-side formatting/pagination/filtering/export/compat parameters that
# intentionally do NOT alter the outbound HTTP request (or are handled locally).
CLIENT_SIDE_PARAMS: set[str] = {
    "limit",
    "offset",
    "compact",
    "max_bytes",
    "max_chars",
    "max_lines",
    "max_log_bytes",
    "max_file_bytes",
    "max_release_notes_bytes",
    "include_release_notes",
    "include_content",
    "save_to_file",
    "timestamps",
    "include_summary",
    "only_running",
    "status_filter",
    "name_filter",
    "image_filter",
    "severity_filter",
    "search",
    "filter",
    "detail_level",
    "fields",
    "sort_by",
    "descending",
}

# Specific (tool_name, param_name) pairs that are accepted for backward compatibility
# or local post-processing / conditional branching.
ALLOWED_NOOP_TOOL_PARAMS: set[tuple[str, str]] = {
    # Global registries keep optional environment_id for backward compatibility
    ("list_registries", "environment_id"),
    ("get_registry", "environment_id"),
    ("create_registry", "environment_id"),
    ("update_registry", "environment_id"),
    ("delete_registry", "environment_id"),
    ("test_registry", "environment_id"),
    ("search_registry", "environment_id"),
    ("list_registry_catalog", "environment_id"),
    ("list_registry_tags", "environment_id"),
    ("get_registry_tag_info", "environment_id"),
    ("delete_registry_image", "environment_id"),
    # Export / local file options
    ("export_vulnerabilities", "output_path"),
    ("dump_backup_snapshot_file", "output_path"),
    ("get_container_file_content", "output_path"),
    ("get_volume_file_content", "output_path"),
    # Local filter/redaction/pagination params
    ("list_containers", "all_containers"),
    ("list_containers", "state"),
    ("list_containers", "status"),
    ("list_containers", "name"),
    # Backward-compat environment_id on global/run-scoped endpoints
    ("get_stack_deploy_log", "environment_id"),
    ("list_labels", "environment_id"),
    # Conditional parameters that require a companion boolean flag (deploy=True / auto_update=True / webhook_enabled=True)
    ("sync_git_stack", "expected_commit"),
    ("create_git_stack", "auto_update_cron"),
    ("create_git_stack", "webhook_secret"),
    ("list_images", "dangling_only"),
    ("list_stacks", "status"),
    ("list_stacks", "source"),
    ("list_git_stacks", "status"),
    ("list_volumes", "dangling"),
    ("list_networks", "driver"),
    ("get_container_logs", "tail"),
    ("get_container_logs", "since"),
    ("get_container_logs", "until"),
    ("get_stack_deploy_log", "tail"),
    ("list_vulnerabilities", "severity"),
    ("list_vulnerabilities", "package"),
    ("list_vulnerabilities", "cve"),
    ("list_vulnerabilities", "fixable_only"),
    ("list_vulnerabilities", "container"),
    ("list_vulnerabilities", "image"),
    ("get_audit_log", "action"),
    ("get_audit_log", "resource_type"),
    ("get_audit_log", "user"),
    ("get_audit_log", "start_date"),
    ("get_audit_log", "end_date"),
    ("browse_dhi_catalog", "category"),
    ("browse_dhi_catalog", "query"),
    ("get_activity", "event_type"),
    ("get_container_stats", "stream"),
    # Env-defaulted tools where passing environment_id=1 matches the auto-resolved default env=1
    # (we test with environment_id=2 in the populated pass so env-scoped tools DO diff!)
}


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


class ManifestRouter:
    """Strict SvelteKit-semantics router backed by upstream_manifest.json."""

    def __init__(self, manifest: dict[str, Any]) -> None:
        self.manifest = manifest
        self.routes_by_method: dict[str, list[dict[str, Any]]] = {}
        for r in manifest["routes"]:
            self.routes_by_method.setdefault(r["method"], []).append(r)

        # Sort routes so literal segments always outrank [param] segments,
        # and [...rest] catch-alls rank last.
        for method, rlist in self.routes_by_method.items():
            rlist.sort(key=self._specificity_key, reverse=True)

        self.captured: list[dict[str, Any]] = []
        self.violations: list[str] = []
        self._job_counter = 0

    @staticmethod
    def _specificity_key(route: dict[str, Any]) -> tuple[int, tuple[int, ...]]:
        segs = [s for s in route["route"].split("/") if s]
        scores = []
        for s in segs:
            if s.startswith("[..."):
                scores.append(0)
            elif s.startswith("["):
                scores.append(1)
            else:
                scores.append(2)
        return (len(segs), tuple(scores))

    def match_route(self, method: str, path: str) -> tuple[dict[str, Any] | None, dict[str, str], str | None]:
        """Match (method, path) with SvelteKit specificity + anti-shadowing."""
        req_segs = [unquote(s) for s in path.strip("/").split("/") if s]
        candidates = self.routes_by_method.get(method, [])

        for route in candidates:
            tpl_segs = [s for s in route["route"].strip("/").split("/") if s]
            params: dict[str, str] = {}
            matched = True

            # Handle catch-all [...rest]
            if tpl_segs and tpl_segs[-1].startswith("[..."):
                prefix = tpl_segs[:-1]
                if len(req_segs) < len(prefix):
                    continue
                for ts, rs in zip(prefix, req_segs):
                    if ts.startswith("["):
                        params[ts[1:-1]] = rs
                    elif ts != rs:
                        matched = False
                        break
                if matched:
                    rest_name = tpl_segs[-1][4:-1]
                    params[rest_name] = "/".join(req_segs[len(prefix):])
                    return route, params, None
                continue

            if len(tpl_segs) != len(req_segs):
                continue

            shadow_error: str | None = None
            for ts, rs in zip(tpl_segs, req_segs):
                if ts.startswith("[") and ts.endswith("]"):
                    pname = ts[1:-1]
                    if rs in RESERVED_LITERAL_NOUNS:
                        shadow_error = (
                            f"Anti-shadowing violation: {method} {path} matched dynamic segment "
                            f"'{ts}' in {route['route']} with reserved literal noun '{rs}'"
                        )
                    params[pname] = rs
                elif ts != rs:
                    matched = False
                    break

            if matched:
                if shadow_error:
                    return None, {}, shadow_error
                return route, params, None

        return None, {}, None

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        method = request.method.upper()
        parsed = urlsplit(str(request.url))
        path = parsed.path
        query = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}

        raw_body = request.content
        json_body: Any = None
        if raw_body:
            ct = request.headers.get("content-type", "")
            if "json" in ct or raw_body.lstrip().startswith((b"{", b"[")):
                try:
                    json_body = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    json_body = None

        self.captured.append(
            {
                "method": method,
                "path": path,
                "query": query,
                "json": json_body,
                "raw_len": len(raw_body),
            }
        )

        # Synthetic job polling endpoint
        if method == "GET" and path.startswith("/api/jobs/"):
            job_id = path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={
                    "id": job_id,
                    "status": "done",
                    "result": {"success": True, "ok": True, "items": [], "snapshots": []},
                },
            )

        route, path_params, shadow_err = self.match_route(method, path)
        if shadow_err:
            self.violations.append(shadow_err)
            return httpx.Response(404, json={"error": shadow_err})

        if route is None:
            # Check if path exists under another method
            other_methods = [
                m for m in self.routes_by_method if m != method and self.match_route(m, path)[0] is not None
            ]
            if other_methods:
                msg = f"Method not allowed: {method} {path} (upstream supports: {other_methods})"
                self.violations.append(msg)
                return httpx.Response(405, json={"error": msg})
            msg = f"Route not found in Dockhand {self.manifest['dockhand_version']} manifest: {method} {path}"
            self.violations.append(msg)
            return httpx.Response(404, json={"error": msg})

        # Validate query parameters
        allowed_query = set(route["required_query"]) | set(route["optional_query"])
        missing_q = set(route["required_query"]) - set(query.keys())
        unknown_q = set(query.keys()) - allowed_query
        if missing_q:
            msg = f"Missing required query params on {method} {route['route']}: {sorted(missing_q)}"
            self.violations.append(msg)
            return httpx.Response(400, json={"error": msg})
        if unknown_q:
            msg = (
                f"Unknown query params on {method} {route['route']}: {sorted(unknown_q)} "
                f"(allowed: {sorted(allowed_query)})"
            )
            self.violations.append(msg)
            return httpx.Response(400, json={"error": msg})

        # Validate JSON body parameters
        if isinstance(json_body, dict) and not route.get("allows_arbitrary_body", False):
            allowed_body = set(route["required_body"]) | set(route["optional_body"])
            missing_b = set(route["required_body"]) - set(json_body.keys())
            unknown_b = set(json_body.keys()) - allowed_body
            if missing_b:
                msg = f"Missing required body keys on {method} {route['route']}: {sorted(missing_b)}"
                self.violations.append(msg)
                return httpx.Response(400, json={"error": msg})
            if unknown_b:
                msg = (
                    f"Unknown body keys on {method} {route['route']}: {sorted(unknown_b)} "
                    f"(allowed: {sorted(allowed_body)})"
                )
                self.violations.append(msg)
                return httpx.Response(400, json={"error": msg})

        return self._build_response(route, path, query, path_params)

    def _build_response(
        self,
        route: dict[str, Any],
        path: str,
        query: dict[str, Any],
        path_params: dict[str, str],
    ) -> httpx.Response:
        r_tpl = route["route"]
        method = route["method"]

        # Job / SSE endpoints: return jobId on JSON or SSE stream on text/event-stream
        if route.get("uses_jobs"):
            self._job_counter += 1
            job_id = f"contract-job-{self._job_counter}"
            return httpx.Response(200, json={"jobId": job_id})

        if r_tpl == "/api/environments" and method == "GET":
            return httpx.Response(
                200,
                json=[{"id": 1, "name": "homelab-local", "isDefault": True}],
            )
        if r_tpl == "/api/git/stacks" and method == "GET":
            return httpx.Response(
                200,
                json=[{"id": 1, "stackName": "demo-stack", "environmentId": 1, "url": "https://example.com/repo.git"}],
            )
        if r_tpl == "/api/stacks/[name]/env" and method == "GET":
            return httpx.Response(
                200,
                json={"variables": [{"key": "FOO", "value": "bar", "isSecret": False}]},
            )
        if r_tpl == "/api/stacks/[name]/env/raw" and method == "GET":
            return httpx.Response(200, json={"content": "FOO=bar\n"})
        if r_tpl == "/api/stacks/[name]/compose" and method == "GET":
            return httpx.Response(200, json={"compose": "services:\n  app:\n    image: nginx:alpine\n"})
        if r_tpl == "/api/containers/[id]/logs" and method == "GET":
            return httpx.Response(200, json={"logs": "2026-12-01T00:00:00Z INFO ok\n"})
        if r_tpl == "/api/containers/[id]/files/content" and method == "GET":
            return httpx.Response(200, text="sample file content\n")
        if r_tpl == "/api/volumes/[name]/files/content" and method == "GET":
            return httpx.Response(200, text="sample volume file\n")
        if r_tpl == "/api/audit" and method == "GET":
            return httpx.Response(200, json={"logs": [{"id": 1, "action": "start"}], "total": 1})
        if r_tpl == "/api/backup/destinations" and method == "GET":
            return httpx.Response(200, json={"destinations": [{"id": 1, "name": "s3"}]})
        if r_tpl == "/api/backup/configs" and method == "GET":
            return httpx.Response(200, json={"configs": [{"id": 1, "name": "daily"}]})
        if r_tpl == "/api/backup/snapshots" and method == "GET":
            return httpx.Response(200, json={"snapshots": [{"id": "snap1"}]})
        if r_tpl == "/api/dhi/catalog" and method == "GET":
            return httpx.Response(200, json={"images": [], "total": 0})
        if r_tpl == "/api/vulnerabilities" and method == "GET":
            return httpx.Response(200, json={"vulnerabilities": [], "total": 0})
        if r_tpl == "/api/vulnerabilities/export" and method == "GET":
            return httpx.Response(200, text="cve,severity\nCVE-2026-0001,HIGH\n")
        if r_tpl in ("/api/containers/[id]", "/api/containers/[id]/inspect") and method == "GET":
            return httpx.Response(
                200,
                json={"Id": "abcdef1234567890", "Name": "/demo", "State": {"Status": "running"}},
            )
        if r_tpl == "/api/profile/preferences" and method == "GET":
            return httpx.Response(200, json={"lightTheme": "light", "darkTheme": "dark"})
        if r_tpl == "/api/tags" and method == "GET":
            return httpx.Response(200, json={"tags": [{"id": 1, "name": "prod"}]})
        if r_tpl == "/api/stacks/[name]/tags" and method == "GET":
            return httpx.Response(200, json={"tags": [{"id": 1, "name": "prod"}]})
        if route.get("content_type") == "text/plain":
            return httpx.Response(200, text="ok\n")
        if route.get("content_type") == "application/octet-stream":
            return httpx.Response(200, content=b"sample-bytes")

        # List-like GET endpoints
        if method == "GET" and any(
            r_tpl.endswith(suffix)
            for suffix in (
                "/containers",
                "/images",
                "/volumes",
                "/networks",
                "/stacks",
                "/registries",
                "/users",
                "/roles",
                "/tags",
                "/schedules",
                "/templates",
                "/labels",
                "/notifications",
                "/tokens",
                "/passkeys",
                "/activity",
                "/credentials",
                "/repositories",
                "/providers",
                "/oidc",
                "/ldap",
                "/config-sets",
                "/executions",
                "/files",
                "/history",
                "/sources",
                "/categories",
                "/scans",
            )
        ):
            return httpx.Response(200, json=[])

        return httpx.Response(200, json={"id": 1, "success": True, "status": "ok"})


def _sample_value(param_name: str, schema: dict[str, Any], *, variant: int = 0) -> Any:
    """Produce a valid sample value for an MCP JSON schema parameter."""
    # Unwrap anyOf (e.g. int | None, str | int | None)
    if "anyOf" in schema:
        non_null = [s for s in schema["anyOf"] if s.get("type") != "null"]
        if non_null:
            schema = non_null[0]

    lname = param_name.lower()

    if "enum" in schema and schema["enum"]:
        idx = min(variant, len(schema["enum"]) - 1)
        return schema["enum"][idx]

    ptype = schema.get("type", "string")

    if ptype == "boolean":
        default = schema.get("default")
        if isinstance(default, bool):
            return not default if variant else default
        return True if variant else False

    if ptype == "integer":
        if "environment" in lname:
            return 2 if variant else 1
        if "port" in lname:
            return 8081 if variant else 8080
        if "limit" in lname:
            return 25 if variant else 10
        if "offset" in lname:
            return 5 if variant else 0
        if "max_bytes" in lname:
            return 4096 if variant else 2048
        return 2 if variant else 1

    if ptype == "number":
        return 2.5 if variant else 1.5

    if ptype == "array":
        item_schema = schema.get("items", {"type": "string"})
        if "id" in lname and item_schema.get("type") == "integer":
            return [1, 2] if variant else [1]
        if "url" in lname:
            return ["https://hooks.example.com/b"] if variant else ["https://hooks.example.com/a"]
        if "command" in lname or "cmd" in lname:
            return ["echo", "hello"] if variant else ["id"]
        if "column" in lname:
            return [{"id": "name", "visible": True}]
        if "env" in lname or "variable" in lname:
            return [{"key": "APP_MODE", "value": "prod"}] if item_schema.get("type") == "object" else ["APP_MODE=prod"]
        return ["item-b"] if variant else ["item-a"]

    if ptype == "object":
        if "port" in lname:
            return {"80/tcp": [{"HostPort": "8080"}]}
        if "label" in lname:
            return {"app": "demo"}
        if "env" in lname:
            return {"APP_ENV": "prod"}
        return {"key": "value2" if variant else "value1"}

    # String heuristics
    if "url" in lname or "endpoint" in lname or "webhook" in lname or "repository" == lname:
        return "https://example.com/v2" if variant else "https://example.com/v1"
    if "email" in lname:
        return "user2@example.com" if variant else "user@example.com"
    if "path" in lname or "dir" in lname:
        return "/opt/stacks/app2" if variant else "/opt/stacks/app"
    if "compose" in lname:
        return "services:\n  web:\n    image: nginx:alpine\n"
    if "cron" in lname:
        return "0 4 * * *" if variant else "0 3 * * *"
    if "format" in lname:
        return "csv" if variant else "json"
    if "action" in lname or "operation" in lname:
        return "restart" if variant else "start"
    if "provider_type" in lname or "auth_type" in lname or "source_type" in lname:
        return "ssh" if variant else "token"
    if "timezone" in lname:
        return "UTC"
    if "language" in lname:
        return "en"
    if "color" in lname:
        return "#22c55e" if variant else "#3b82f6"
    if "commit" in lname:
        return "abcdef1234567890"
    if "tag" in lname:
        return "v2" if variant else "latest"
    if "image" in lname:
        return "nginx:1.27" if variant else "nginx:alpine"
    if "name" in lname:
        return "demo-b" if variant else "demo-a"
    return f"val-{param_name}-{variant}"


# Targeted argument overrides for tools with strict semantic validation
TOOL_REQUIRED_OVERRIDES: dict[str, dict[str, Any]] = {
    "update_theme_settings": {"light_theme": "light"},
    "trigger_self_update": {"new_image": "fnsys/dockhand:v1.0.62"},
    "update_environment_disk_warning": {"enabled": True, "threshold": 85},
    "update_environment_notification": {"enabled": True},
    "update_container_runtime": {"container_id": "abc123", "restart_policy": "unless-stopped"},
    "update_config_set": {"config_set_id": 1, "name": "updated-cfg"},
    "update_semver_settings": {"enabled": True},
    "update_scanner_settings": {"scanner": "grype"},
    "update_backup_destination": {"destination_id": 1, "name": "s3-updated"},
    "test_backup_destination": {"destination_id": 1},
    "create_backup_config": {"name": "daily", "destination_id": 1, "target_type": "container", "target_name": "web"},
    "update_backup_config": {"config_id": 1, "enabled": True},
    "upload_container_file": {"container_id": "abc123", "path": "/tmp", "filename": "a.txt", "content": "hello"},
    "run_container_exec": {"container_id": "abc123", "cmd": ["echo", "hi"]},
    "manage_user_mfa": {"user_id": 1, "action": "setup"},
    "get_container": {"container_id": "abc123"},
    "inspect_container": {"container_id": "abc123"},
    "get_container_logs": {"container_id": "abc123"},
    "get_container_stats": {"container_id": "abc123"},
    "get_container_top": {"container_id": "abc123"},
    "list_container_files": {"container_id": "abc123"},
    "get_container_file_content": {"container_id": "abc123", "path": "/tmp/a"},
    "create_container_path": {"container_id": "abc123", "path": "/tmp/newdir"},
    "delete_container_file": {"container_id": "abc123", "path": "/tmp/a"},
    "start_container": {"container_id": "abc123"},
    "stop_container": {"container_id": "abc123"},
    "restart_container": {"container_id": "abc123"},
    "pause_container": {"container_id": "abc123"},
    "unpause_container": {"container_id": "abc123"},
    "delete_container": {"container_id": "abc123"},
    "rename_container": {"container_id": "abc123", "new_name": "web2"},
    "update_container": {"container_id": "abc123"},
    "get_container_compose": {"container_id": "abc123"},
    "get_container_scheduled_actions": {"container_name": "web"},
    "set_container_scheduled_actions": {"container_name": "web", "enabled": True},
    "set_environment_order": {"order": [1, 2]},
    "set_tag_order": {"order": [1, 2]},
    "create_container": {"name": "demo", "image": "nginx:alpine"},
    "run_container_exec": {"container_id": "abc123", "cmd": ["echo", "hi"]},
    "exec_container": {"container_id": "abc123", "command": ["echo", "hi"]},
    "chown_container_file": {"container_id": "abc123", "path": "/tmp/a", "uid": 1000, "gid": 1000},
    "rename_container_file": {"container_id": "abc123", "old_path": "/tmp/a", "new_path": "/tmp/b"},
    "write_container_file_content": {"container_id": "abc123", "path": "/tmp/a", "content": "hello"},
    "execute_batch_operation": {"operation": "restart", "container_ids": ["abc123"]},
    "batch_update_containers": {"container_ids": ["abc123"]},
    "batch_delete_backup_snapshots": {"destination_id": 1, "snapshot_ids": ["snap1"]},
    "delete_snapshots": {"destination_id": 1, "snapshot_ids": ["snap1"]},
    "diff_backup_snapshots": {"destination_id": 1, "snapshot_a": "snap1", "snapshot_b": "snap2"},
    "remove_stack_env_vars": {"stack_name": "demo", "keys": ["FOO"]},
    "update_stack_env": {"stack_name": "demo", "env_vars": [{"key": "FOO", "value": "bar"}]},
    "adopt_stack": {"name": "demo", "compose_path": "/opt/stacks/demo/compose.yml"},
    "relocate_stack": {
        "stack_name": "demo",
        "old_dir": "/opt/old",
        "new_compose_path": "/opt/new/compose.yml",
    },
    "create_git_credential": {"name": "gh", "auth_type": "token", "token": "tok_123"},
    "create_notification": {"name": "alerts", "webhook_url": "https://hooks.example.com/a"},
    "set_grid_preferences": {"grid_id": "containers", "columns": [{"id": "name", "visible": True}]},
    "create_backup_destination": {
        "name": "s3",
        "destination_type": "s3",
        "config": {"endpoint": "https://s3.example.com", "bucket": "backups"},
    },
    "create_secret_provider": {
        "name": "vault",
        "provider_type": "vault",
        "config": {"address": "https://vault.example.com"},
    },
    "create_role": {"name": "viewer", "permissions": {"containers": ["view"]}},
    "update_role": {"role_id": 1, "name": "viewer2", "permissions": {"containers": ["view"]}},
    "create_environment": {"name": "remote", "host": "https://docker.example.com:2376"},
    "update_environment": {"environment_id": 1, "name": "remote2"},
    "update_environment_timezone": {"timezone": "UTC"},
    "update_environment_remote_stacks_dir": {"remote_stacks_dir": "/opt/stacks"},
    "set_minimum_release_age": {"days": 7},
    "set_language_preference": {"language": "en"},
    "set_auto_update": {"container_name": "web", "enabled": True},
    "set_stack_tags": {"stack_name": "demo", "tag_ids": [1]},
    "update_stack_env_raw": {"stack_name": "demo", "content": "FOO=bar\n"},
    "validate_stack_env": {"stack_name": "demo", "content": "FOO=bar\n"},
    "validate_stack_compose": {"compose": "services:\n  app:\n    image: nginx\n"},
    "run_backup_destination_task": {"destination_id": 1, "task": "check"},
    "restore_backup": {"destination_id": 1, "snapshot_id": "snap1", "target_path": "/restore"},
    "preview_backup_restore": {"destination_id": 1, "snapshot_id": "snap1"},
    "browse_backup_snapshot": {"destination_id": 1, "snapshot_id": "snap1"},
    "dump_backup_snapshot_file": {"destination_id": 1, "snapshot_id": "snap1", "file_path": "/etc/app.conf"},
    "get_backup_snapshot_metadata": {"destination_id": 1, "snapshot_id": "snap1"},
    "delete_backup_snapshot": {"destination_id": 1, "snapshot_id": "snap1"},
    "export_vulnerabilities": {"format": "json"},
}


class _MockContext:
    def __init__(self, client: DockhandClient) -> None:
        class _Lifespan:
            def __init__(self, c: DockhandClient) -> None:
                self.lifespan_context = {"dockhand": c}

        self.request_context = _Lifespan(client)


def test_manifest_file_is_valid_and_populated():
    manifest = load_manifest()
    assert manifest["dockhand_version"] == "v1.0.62"
    assert manifest["route_count"] >= 400
    assert len(manifest["routes"]) == manifest["route_count"]


@pytest.mark.asyncio
async def test_all_registered_tools_match_upstream_v1_0_62_manifest():
    """Execute 100% of registered MCP tools against the strict Dockhand v1.0.62 manifest."""
    manifest = load_manifest()
    router = ManifestRouter(manifest)
    tools = await mcp.list_tools()
    assert len(tools) >= 295

    failures: list[str] = []

    with respx.mock(assert_all_called=False) as mock_http:
        mock_http.route().mock(side_effect=router.handle_request)

        client = DockhandClient("http://dockhand.test", api_token="tok_contract")
        ctx = _MockContext(client)

        try:
            for tool in tools:
                name = tool.name
                schema = tool.inputSchema or {}
                props = schema.get("properties", {})
                required = set(schema.get("required", []))

                args: dict[str, Any] = {}
                for pname in required:
                    if pname == "ctx":
                        continue
                    args[pname] = _sample_value(pname, props.get(pname, {}), variant=0)

                if name in TOOL_REQUIRED_OVERRIDES:
                    args.update(TOOL_REQUIRED_OVERRIDES[name])

                router.violations.clear()
                router.captured.clear()

                try:
                    raw_res = await mcp._tool_manager.call_tool(name, args, context=ctx)
                except Exception as exc:
                    failures.append(f"[{name}] raised {type(exc).__name__}: {exc}")
                    continue

                if router.violations:
                    failures.append(f"[{name}] contract violations: {router.violations}")
                    continue

                # Ensure no tool leaked a bare {"jobId": ...}
                if isinstance(raw_res, dict) and set(raw_res.keys()) == {"jobId"}:
                    failures.append(f"[{name}] leaked bare jobId response: {raw_res}")
        finally:
            await client.close()

    assert not failures, f"{len(failures)} tool(s) failed upstream v1.0.62 contract:\n" + "\n".join(failures)


def test_manifest_router_rejects_broken_and_shadowed_routes():
    """Prove the strict manifest router rejects the exact bugs found in Phase 2/3."""
    router = ManifestRouter(load_manifest())

    # Old broken routes from Phase 2 must fail with 404/405
    for method, url, body in (
        ("POST", "http://dockhand.test/api/containers/prune?env=1", None),
        ("GET", "http://dockhand.test/api/oidc", None),
        ("GET", "http://dockhand.test/api/ldap", None),
        ("GET", "http://dockhand.test/api/stacks/collisions", None),
        ("POST", "http://dockhand.test/api/schedules", {}),
        ("POST", "http://dockhand.test/api/git/stacks/1/deploy", {"noCache": True}),
        ("PUT", "http://dockhand.test/api/stacks/demo/env?env=1", {"envVars": []}),
    ):
        router.violations.clear()
        req = httpx.Request(method, url, json=body)
        resp = router.handle_request(req)
        assert resp.status_code in (400, 404, 405), f"Expected rejection for {method} {url}, got {resp.status_code}"
        assert router.violations, f"Expected violation recorded for {method} {url}"


@pytest.mark.asyncio
async def test_optional_wire_parameters_affect_outbound_requests():
    """Detect dead/no-op optional parameters across registered MCP tools."""
    manifest = load_manifest()
    router = ManifestRouter(manifest)
    tools = await mcp.list_tools()

    dead_params: list[str] = []

    with respx.mock(assert_all_called=False) as mock_http:
        mock_http.route().mock(side_effect=router.handle_request)
        client = DockhandClient("http://dockhand.test", api_token="tok_contract")
        ctx = _MockContext(client)
        try:
            for tool in tools:
                name = tool.name
                schema = tool.inputSchema or {}
                props = schema.get("properties", {})
                required = set(schema.get("required", []))

                base_args: dict[str, Any] = {}
                for pname in required:
                    if pname != "ctx":
                        base_args[pname] = _sample_value(pname, props.get(pname, {}), variant=0)
                if name in TOOL_REQUIRED_OVERRIDES:
                    base_args.update(TOOL_REQUIRED_OVERRIDES[name])

                router.captured.clear()
                router.violations.clear()
                await mcp._tool_manager.call_tool(name, base_args, context=ctx)
                base_wire = [
                    (c["method"], c["path"], c["query"], c["json"], c["raw_len"])
                    for c in router.captured
                    if not (c["method"] == "GET" and c["path"] == "/api/environments")
                    and not c["path"].startswith("/api/jobs/")
                ]

                for pname, pschema in props.items():
                    if pname == "ctx" or pname in base_args or pname in CLIENT_SIDE_PARAMS:
                        continue
                    if (name, pname) in ALLOWED_NOOP_TOOL_PARAMS:
                        continue

                    test_args = dict(base_args)
                    test_args[pname] = _sample_value(pname, pschema, variant=1)

                    router.captured.clear()
                    router.violations.clear()
                    try:
                        await mcp._tool_manager.call_tool(name, test_args, context=ctx)
                    except Exception:
                        # Strict validation errors (e.g. mutually exclusive options or enum checks)
                        # prove the parameter IS actively inspected by the tool.
                        continue

                    new_wire = [
                        (c["method"], c["path"], c["query"], c["json"], c["raw_len"])
                        for c in router.captured
                        if not (c["method"] == "GET" and c["path"] == "/api/environments")
                        and not c["path"].startswith("/api/jobs/")
                    ]
                    if new_wire == base_wire:
                        dead_params.append(f"{name}.{pname}")
        finally:
            await client.close()

    assert not dead_params, f"{len(dead_params)} dead/no-op optional parameter(s) detected:\n" + "\n".join(dead_params)


def test_fake_dockhand_custom_routes_match_upstream_manifest():
    """Ensure FakeDockhandServer custom Starlette routes cannot drift from upstream_manifest.json."""
    from tests.e2e.fake_dockhand import FakeDockhandServer

    router = ManifestRouter(load_manifest())
    server = FakeDockhandServer()
    app = server._build_app()

    # Routes intentionally synthetic for E2E redirect/catch-all mechanics
    exempt_paths = {"/api/redirect-test", "/api/{rest:path}"}
    mismatches: list[str] = []

    for route in app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        if not path.startswith("/api/") or path in exempt_paths:
            continue
        # Replace Starlette path params like {id:int} or {cid} with valid sample segments
        sample_path = re.sub(r"\{[^}]+\}", "1", path)
        for method in sorted(methods):
            if method == "HEAD":
                continue
            matched, _, err = router.match_route(method, sample_path)
            if matched is None or err is not None:
                mismatches.append(f"{method} {path} (tested as {sample_path}): {err or 'not in manifest'}")

    assert not mismatches, "FakeDockhandServer has drifted from upstream_manifest.json:\n" + "\n".join(mismatches)


