# Dockhand MCP Server

[![CI Tests](https://github.com/roscocheeta/dockhand-mcp-py/actions/workflows/test.yml/badge.svg)](https://github.com/roscocheeta/dockhand-mcp-py/actions/workflows/test.yml)
[![Security & Audit](https://github.com/roscocheeta/dockhand-mcp-py/actions/workflows/security.yml/badge.svg)](https://github.com/roscocheeta/dockhand-mcp-py/actions/workflows/security.yml)
[![GitHub Release](https://img.shields.io/github/v/release/roscocheeta/dockhand-mcp-py?color=blue&logo=github)](https://github.com/roscocheeta/dockhand-mcp-py/releases)
[![Python Versions](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A high-performance Model Context Protocol (MCP) server for [Dockhand](https://dockhand.dev/), enabling LLM agents (Claude Desktop, Cursor, Antigravity, Windsurf) to monitor, inspect, and manage Docker environments, containers, compose stacks, and GitOps workflows.

Written in Python using the official `mcp` SDK and FastMCP.

---

## Key Features

- **Agent Ergonomics & Auto-Resolution**:
  - `environment_id` is optional across all tools, auto-resolving to the primary host environment in single-host setups or via `DOCKHAND_DEFAULT_ENV`.
  - Detects unreachable Docker daemons via Dockhand v1.0.61+ `X-Dockhand-Env-Error` headers and surfaces explicit errors instead of misleading empty lists.
  - Git stacks can be referenced by human-readable names (e.g. `stack_id="radarr"`) without pre-querying numeric stack IDs.
- **Token Efficiency & Compact Inspect Mode**:
  - Compact container listings, truncated 12-char SHA256 IDs, and noisy label suppression.
  - `compact: true` inspect mode for `get_container` and `inspect_container` drops bulky Docker engine internals (graph drivers, layer trees), reducing LLM context window consumption by up to 65%.
- **Atomic GitOps Deployments**:
  - `sync_and_deploy_git_stack` (and `sync_git_stack(deploy=True)`) syncs and deploys in a single round-trip, stripping massive SHA256 digest manifests.
- **Shell Strings in Container Exec**:
  - `run_container_exec` accepts plain shell strings (`cmd: "ps aux | grep nginx"`), automatically executing via `["/bin/sh", "-c", cmd]`.
- **Advanced Log Querying**:
  - `get_container_logs` supports `timestamps: bool = True` and human relative durations or ISO timestamps (`since="1h"` or `since="24h"`).
- **Transparent Authentication**:
  - Supports scoped Bearer API tokens (`DOCKHAND_API_TOKEN`) and session-cookie login (`DOCKHAND_USERNAME` + `DOCKHAND_PASSWORD`) with proactive ~24h session refresh and an `asyncio.Lock` preventing concurrent 401 retry storms.
- **Protocol Safety**:
  - Explicitly routes all Python logging to `sys.stderr` to prevent JSON-RPC transport corruption over stdio.
- **Proactive Security & Guardrails**:
  - Automatically redacts sensitive credentials (`hawserToken`, `tlsKey`, `.env` secrets, passwords, webhook tokens, OIDC/LDAP secrets) from all API responses.
  - Enforces MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`) and an optional strict `DOCKHAND_READ_ONLY=true` mode.

---

## Configuration Reference

The server is configured via environment variables:

| Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `DOCKHAND_URL` / `DOCKHAND_BASE_URL` | String | *(Required)* | Base URL of your Dockhand instance (e.g. `http://dockhand.local:3866`). |
| `DOCKHAND_API_TOKEN` | String | *None* | Scoped Bearer API token created in Dockhand (Recommended). |
| `DOCKHAND_USERNAME` | String | *None* | Username for cookie-based session login (alternative to API token). |
| `DOCKHAND_PASSWORD` | String | *None* | Password for cookie-based session login. |
| `DOCKHAND_DEFAULT_ENV` | Integer | *Auto* | Default environment ID override. If omitted, auto-resolves single environment. |
| `DOCKHAND_READ_ONLY` | Boolean | `false` | When `true`, exposes only read-only tools and blocks all POST/PUT/DELETE calls. |
| `DOCKHAND_VERIFY_SSL` | Boolean | `true` | Set to `false` if your homelab uses private self-signed TLS certificates. |
| `DOCKHAND_TIMEOUT` | Float | `30.0` | Request timeout in seconds for standard HTTP endpoints. |
| `DOCKHAND_DISABLE_TOOLS` | String | *None* | Comma-separated list of tool names to hide from the registered catalog. |
| `DOCKHAND_EXPORT_DIR` | String | *None* | Optional sandboxed directory for saving full CSV/JSON vulnerability exports (`export_vulnerabilities(..., save_to_file=True)`). Disabled by default. |

---

## Client Setup

### Claude Desktop

Add the following to your `claude_desktop_config.json`:
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "dockhand": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/roscocheeta/dockhand-mcp-py.git", "dockhand-mcp"],
      "env": {
        "DOCKHAND_URL": "http://your-dockhand-instance:3866",
        "DOCKHAND_API_TOKEN": "dh_your_api_token_here"
      }
    }
  }
}
```

### Antigravity (IDE & CLI)

Configure globally in `~/.gemini/config/mcp_config.json` or per-workspace in `.agents/mcp_config.json`:

```json
{
  "mcpServers": {
    "dockhand": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/roscocheeta/dockhand-mcp-py.git", "dockhand-mcp"],
      "env": {
        "DOCKHAND_URL": "http://your-dockhand-instance:3866",
        "DOCKHAND_API_TOKEN": "dh_your_api_token_here"
      }
    }
  }
}
```

### Cursor / Windsurf / VS Code

In your extension's MCP settings configuration (`mcp_settings.json`):

```json
{
  "mcpServers": {
    "dockhand": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/roscocheeta/dockhand-mcp-py.git", "dockhand-mcp"],
      "env": {
        "DOCKHAND_URL": "http://your-dockhand-instance:3866",
        "DOCKHAND_API_TOKEN": "dh_your_api_token_here"
      }
    }
  }
}
```

---

## Available Tools (296 Tools)

### Containers & Scheduled Actions
- **Inspection & State**: `list_containers` (supports `status="running"`, `search="*pattern*"` wildcard filters, and `limit`/`offset` pagination), `get_container` (with `compact=True`), `inspect_container`, `get_container_stats`, `get_container_sizes` (sorted largest-first with pagination), `get_container_top`, `get_container_compose`.
- **Logs & Execution**: `get_container_logs` (supports `tail`, `timestamps=True`, `since="1h"`), `run_container_exec` (accepts shell strings or argument arrays), `exec_container`.
- **File System Operations**: `list_container_files`, `get_container_file_content` (with truncation), `write_container_file_content`, `upload_container_file` (base64 encoded), `create_container_path`, `chown_container_file`, `delete_container_file`, `rename_container_file`.
- **Lifecycle & Updates**: `start_container`, `stop_container`, `restart_container`, `pause_container`, `unpause_container`, `create_container`, `update_container` (supports setting/clearing primary network static IPs `network_ipv4_address`/`network_ipv6_address` in Dockhand v1.0.62+), `update_container_runtime` (in-place CPU, memory, PIDs, blkio, and restart policy updates without recreation), `batch_update_containers` (SSE bulk recreation with optional vulnerability criteria), `rename_container`, `delete_container`, `check_container_updates`, `get_pending_container_updates` (supports `compact=True` token optimization; held update release notes surfaced during cooldown).
- **Scheduled Actions**: `get_container_scheduled_actions`, `set_container_scheduled_actions` (daily start/stop or cron).

### Stacks (Docker Compose)
- **Deployment & Lifecycle**: `list_stacks` (supports `search="*pattern*"` wildcard filter and `limit`/`offset` pagination), `create_stack`, `deploy_stack` (supports `respect_pull_policy`, `pull_base`), `start_stack`, `stop_stack`, `restart_stack` (supports `mode="restart"|"ordered"|"recreate"`), `down_stack`, `delete_stack`, `adopt_stack`, `relocate_stack`, `convert_stack_to_git` (convert local stack to Git tracking).
- **Compose & Metrics**: `get_stack_compose`, `update_stack_compose` (supports `pull`, `build`, `force_recreate`), `validate_stack_compose`, `scan_stacks`, `list_stack_sources`, `get_stack_stats`, `get_stack_path_hints`, `get_stack_deploy_history`, `get_stack_deploy_log`.
- **Environment Management**: `get_stack_env`, `get_stack_env_raw`, `update_stack_env`, `update_stack_env_raw`, `remove_stack_env_vars`, `validate_stack_env`, `get_stack_delete_preview`.

### Git Stacks & GitOps
- **Git Stacks**: `list_git_stacks` (supports `search="*pattern*"` and `limit`/`offset` pagination), `get_git_stack`, `review_git_stack` (pre-deploy git diff vs deployed commit with automatic secret redaction and bounded file payloads in Dockhand v1.0.62+), `deploy_git_stack` (supports `expected_commit`), `sync_git_stack` (with `deploy=True`), `sync_and_deploy_git_stack`, `create_git_stack`, `update_git_stack`, `delete_git_stack`, `convert_git_stack_to_local` (convert Git stack back to local management). *All stack tools accept human names (e.g. `"radarr"`).*
- **Git Repositories & Credentials**: `list_git_repositories`, `create_git_repository`, `update_git_repository`, `delete_git_repository`, `sync_git_repository`, `deploy_git_repository`, `test_git_repository`, `list_git_credentials`, `create_git_credential`, `update_git_credential`, `delete_git_credential`.

### Environments & System
- **Environments & Hawser**: `list_environments`, `get_environment`, `create_environment`, `update_environment`, `delete_environment`, `test_environment`, `get_environment_update_check_settings`, `update_environment_update_check_settings`, `get_environment_report`, `get_environment_report_settings`, `update_environment_report_settings`, `get_environment_build_cache_prune_settings`, `update_environment_build_cache_prune_settings` (supports clearing saved `until` via `""` and `reserved_space` via `0`/`""`), `trigger_environment_build_cache_prune`, `get_environment_image_prune_settings`, `update_environment_image_prune_settings`, `trigger_environment_image_prune`, `get_environment_disk_warning`, `update_environment_disk_warning`, `get_environment_timezone`, `update_environment_timezone`, `get_environment_remote_stacks_dir`, `update_environment_remote_stacks_dir`, `list_environment_notifications`, `attach_environment_notification`, `update_environment_notification`, `delete_environment_notification`, `get_hawser_status`, `list_hawser_tokens`, `create_hawser_token`, `delete_hawser_token`.
- **System, Diagnostics, Dashboard, Audit & Self-Update**: `health_check`, `get_server_info`, `get_host_info`, `get_system_disk_usage`, `get_dashboard`, `get_activity`, `get_audit_log`, `get_audit_users`, `get_job`, `get_dependencies`, `get_exposure_status`, `dismiss_exposure_warning`, `get_changelog`, `check_self_update`, `trigger_self_update`, `get_self_update_progress` (bounded + redacted sidecar logs), `prune_all`, `prune_containers`, `prune_images` (defaults to `dangling=True`), `prune_networks`, `prune_volumes`, `prune_build_cache` (supports `all`, `until`, and `reserved_space` in Dockhand v1.0.60+).

### Networks, Volumes & Images
- **Networks**: `list_networks` (supports `search` and `limit`/`offset` pagination), `get_network`, `inspect_network`, `create_network`, `delete_network`, `connect_container_to_network`, `disconnect_container_from_network`.
- **Volumes**: `list_volumes` (supports `search` and `limit`/`offset` pagination), `get_volume`, `inspect_volume`, `create_volume`, `delete_volume`, `browse_volume` (paginated), `get_volume_file_content` (bounded `max_bytes=32768` + automatic `.env`/config secret redaction), `release_volume_browser`, `clone_volume`.
- **Images**: `list_images` (supports `search` and `limit`/`offset` pagination), `get_image_history`, `remove_image`, `pull_image` (with optional vulnerability scan), `tag_image`, `push_image`.

### Backups & Restore (Restic — 30 Tools)
- **Destinations**: `list_backup_destinations` (compact + wildcard search & pagination), `get_backup_destination` (redacts passwords, SSH private keys, TLS certs, and secret `envVars`), `create_backup_destination`, `update_backup_destination`, `delete_backup_destination`, `init_backup_destination`, `test_backup_destination` (saved ID or inline), `verify_backup_destination` (SSE), `run_backup_destination_task` (`unlock`/`check`/`prune`/`stats`/`repair-index`/`repair-snapshots`), `rotate_backup_destination_key`.
- **Configurations**: `list_backup_configs`, `get_backup_config`, `create_backup_config`, `update_backup_config`, `delete_backup_config`, `run_backup_config` (SSE), `stop_backup_config`.
- **Snapshots & Inspection**: `list_backup_snapshots` (default `limit=50`), `delete_backup_snapshot`, `batch_delete_backup_snapshots`, `browse_backup_snapshot` (paginated, default `limit=100`), `get_backup_snapshot_metadata` (redacted), `dump_backup_snapshot_file` (bounded streaming `max_bytes=32768`, auto-redacts `.env`/YAML/config secrets), `diff_backup_snapshots` (paginated).
- **Restore & Helpers**: `get_backup_instance_id`, `get_backup_stack_path`, `list_backup_stack_dir` (paginated), `preview_backup_restore`, `restore_backup` (SSE, supports `keep_git_link` in Dockhand v1.0.62+), `stop_backup_restore`.

### Security, Users & Preferences
- **Security & Scans**: `list_vulnerabilities` (supports server-side filtering, `limit`/`offset` pagination, and multi-environment `environment_ids` in Dockhand v1.0.61+), `get_vulnerability_count` (supports `group_by` `'container'`, `'image'`, or `'stack'` in Dockhand v1.0.59+, and multi-environment `environment_ids` without `group_by` in v1.0.61+), `scan_all_vulnerabilities` (supports multi-environment `environment_ids` in v1.0.61+), `export_vulnerabilities` (hybrid CSV/JSON export: bounded inline by default with `max_bytes=32768`, or zero-token streaming to disk inside `DOCKHAND_EXPORT_DIR` when `save_to_file=True`), `list_image_scans`, `scan_image` (Grype or Trivy), `get_scanner_settings` (`settings_only=True` default), `update_scanner_settings`, `reset_scanner`, `clear_scanner_cache`.
- **Users, RBAC, MFA, Tokens & Passkeys**: `list_users`, `get_user`, `create_user`, `update_user`, `delete_user`, `list_roles`, `get_role`, `create_role`, `update_role`, `delete_role`, `list_user_roles`, `assign_user_role`, `remove_user_role`, `manage_user_mfa` (redacts secret/QR/recovery codes), `disable_user_mfa`, `list_tokens`, `create_token`, `delete_token`, `list_passkeys`, `delete_passkey`, `list_oidc_providers`, `list_ldap_providers`, `test_oidc_provider`, `test_ldap_provider`.
- **Registries, DHI & Secret Providers**: `list_registries`, `get_registry`, `create_registry`, `update_registry`, `delete_registry`, `test_registry`, `search_registry`, `list_registry_catalog`, `list_registry_tags`, `get_registry_tag_info`, `delete_registry_image`, `browse_dhi_catalog` (token-optimized Docker Hardened Images catalog browser with `limit=20` and `compact=True` in Dockhand v1.0.62+), `list_dhi_categories`, `get_dhi_image_details` (CVEs, VEX, SBOM, SLSA level, and scan attestations for a `dhi.io` image tag), `list_secret_providers`, `get_secret_provider`, `create_secret_provider`, `update_secret_provider`, `delete_secret_provider`, `test_secret_provider`, `probe_secret_provider` (key names only), `get_default_secret_provider`, `set_default_secret_provider` (Psono, SOPS age key, Vaultwarden `bwv://` in Dockhand v1.0.62+).
- **Notifications, Config Sets, Schedules, Auto-Update & Preferences**: `list_notifications`, `get_notification`, `create_notification`, `test_notification`, `list_notification_event_types`, `trigger_test_notification`, `list_config_sets`, `get_config_set`, `update_config_set`, `delete_config_set`, `list_schedules`, `run_schedule`, `toggle_schedule`, `toggle_system_schedule`, `delete_schedule`, `list_schedule_executions` (default `limit=25`), `get_schedule_execution` (bounded + redacted logs), `delete_schedule_execution`, `get_schedule_settings`, `update_schedule_settings`, `list_templates`, `list_labels`, `get_auto_update`, `set_auto_update`, `execute_batch_operation`, `get_general_settings`, `update_general_settings`, `get_semver_settings`, `update_semver_settings`, `get_minimum_release_age`, `set_minimum_release_age`, `get_pinned_digest_report`, `set_pinned_digest_report`, `get_language_preference`, `set_language_preference` (supports `en`, `de`, `es-ES`, `fr-FR`, `fr-CA`, `it`, `nl`, `pl`, `bg`, `ru`, `uk`, `tr`, `pt-BR`, `ko`, `ja`, `zh-CN`, etc.), `get_preferences`, `set_preferences`, `get_theme_settings`, `update_theme_settings`, `get_sidebar_preferences`, `set_grid_preferences`, `get_environment_order`, `set_environment_order`, `reset_environment_order`, `get_tag_order`, `set_tag_order`, `reset_tag_order`, `list_tags`, `create_tag`, `update_tag`, `delete_tag`, `get_stack_tags`, `set_stack_tags`.

---

## Security Invariants

1. **Best-Effort Secret Redaction**: Passwords, tokens, private keys (`hawserToken`, `tlsKey`), container logs/exec output, file reads, and sensitive container labels are automatically redacted on a best-effort basis before response serialization (with one-time token creation endpoints `create_token` and `create_hawser_token` documented as explicit exceptions).
2. **Read-Only Enforcement**: When `DOCKHAND_READ_ONLY=true` is set, all write operations (`create_*`, `update_*`, `delete_*`, `prune_*`) fail-fast before invoking network requests.
3. **Transport Integrity**: All diagnostic logging writes to `sys.stderr`. Standard output (`sys.stdout`) is reserved exclusively for JSON-RPC frame delivery.
4. **Input Sanitization**: Dynamic URL path segments pass through strict URL encoding (`encode_path`) to prevent path traversal or injection.

---

## Development & Testing

This project uses [`uv`](https://docs.astral.sh/uv/) for Python packaging and testing.

```bash
# Clone the repository
git clone https://github.com/roscocheeta/dockhand-mcp-py.git
cd dockhand-mcp-py

# Install dependencies and sync virtual environment
uv sync --extra dev

# Run full test suite with coverage
uv run --no-sync pytest --cov=dockhand_mcp --cov-report=term-missing

# Run security audit on dependencies and SAST
uv tool run pip-audit
uv tool run bandit -r dockhand_mcp -ll

# Verify package build
uv build
```

### Contributing & Guidelines
We welcome contributions! Please review:
- [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, local development setup, and pull request standards.
- [AGENTS.md](AGENTS.md) for deep architectural invariants, testing hygiene, and release lifecycle specifications.

---

## Roadmap

- [ ] **PyPI Distribution**: Publish to PyPI to enable single-command instant execution via `uvx dockhand-mcp-py`.
- [ ] **Automated Release Publishing**: Automated trusted publisher publishing to PyPI on GitHub release tags.
- [x] **Container Runtime Updates**: In-place constraint updates (`update_container_runtime`: CPU, memory limits, PIDs, blkio, restart policies) without container recreation.
- [x] **Result Pagination**: Optional `limit` and `offset` pagination for large environments with hundreds of containers, images, networks, volumes, or stacks (pass `limit` to receive the `total` / `hasMore` envelope; `offset` alone preserves the existing list shape).
- [x] **CodeQL Security Analysis**: Enabled CodeQL scanning on the public repository.

---

## License

[MIT License](LICENSE)
