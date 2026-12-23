"""
Register all Dockhand MCP tools with MCP ToolAnnotations and optional read-only filtering.
"""

import os
from typing import Any, Callable, Optional

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .environments import register_environment_tools
from .system import register_system_tools
from .containers import register_container_tools
from .images import register_image_tools
from .stacks import register_stack_tools
from .git_stacks import register_git_stack_tools
from .git_credentials import register_git_credential_tools
from .git_repositories import register_git_repository_tools
from .networks import register_network_tools
from .volumes import register_volume_tools
from .registries import register_registry_tools
from .users import register_user_tools
from .audit import register_audit_tools
from .dashboard import register_dashboard_tools
from .misc import register_misc_tools
from .security import register_security_tools
from .auth_providers import register_auth_provider_tools
from .tags import register_tag_tools
from .backups import register_backup_tools

_READ_ONLY_PREFIXES = ("get_", "list_", "inspect_")
_READ_ONLY_EXACT = frozenset({
    "health_check",
    "review_git_stack",
    "browse_dhi_catalog",
    "browse_backup_snapshot",
    "diff_backup_snapshots",
    "dump_backup_snapshot_file",
    "browse_volume",
    "check_self_update",
    "search_registry",
})
# Tools that remain available in DOCKHAND_READ_ONLY=true mode by enforcing
# read-only behavior at runtime (e.g. disabling local file writes).
_READ_ONLY_COMPATIBLE = frozenset({
    "export_vulnerabilities",
})

_DESTRUCTIVE_PREFIXES = ("delete_", "remove_", "prune_", "down_", "reset_", "exec_", "stop_", "restart_", "convert_")
_DESTRUCTIVE_EXACT = frozenset({
    "run_container_exec",
    "create_container_path",
    "write_container_file_content",
    "upload_container_file",
    "chown_container_file",
    "rename_container_file",
    "update_container",
    "update_container_runtime",
    "update_stack_compose",
    "update_stack_env",
    "update_stack_env_raw",
    "deploy_stack",
    "deploy_git_stack",
    "deploy_git_repository",
    "sync_git_stack",
    "sync_and_deploy_git_stack",
    "relocate_stack",
    "execute_batch_operation",
    "update_environment",
    "update_environment_build_cache_prune_settings",
    "trigger_environment_build_cache_prune",
    "run_schedule",
    "run_backup_config",
    "init_backup_destination",
    "run_backup_destination_task",
    "rotate_backup_destination_key",
    "batch_delete_backup_snapshots",
    "restore_backup",
    "disconnect_container_from_network",
    "batch_update_containers",
    "update_environment_image_prune_settings",
    "trigger_environment_image_prune",
    "clear_scanner_cache",
    "trigger_self_update",
    "manage_user_mfa",
    "disable_user_mfa",
    "export_vulnerabilities",
    "update_user",
    "assign_user_role",
    "update_role",
    "update_general_settings",
    "set_auto_update",
})

# Explicit allowlist of reviewed non-destructive mutating tools.
# Any unknown non-read-only tool defaults to destructiveHint=True (fail-safe).
_NON_DESTRUCTIVE_MUTATORS = frozenset({
    "adopt_stack",
    "attach_environment_notification",
    "check_container_updates",
    "clone_volume",
    "connect_container_to_network",
    "create_backup_config",
    "create_backup_destination",
    "create_container",
    "create_environment",
    "create_git_credential",
    "create_git_repository",
    "create_git_stack",
    "create_hawser_token",
    "create_network",
    "create_notification",
    "create_registry",
    "create_role",
    "create_secret_provider",
    "create_stack",
    "create_tag",
    "create_token",
    "create_user",
    "create_volume",
    "dismiss_exposure_warning",
    "pause_container",
    "preview_backup_restore",
    "probe_secret_provider",
    "pull_image",
    "push_image",
    "release_volume_browser",
    "rename_container",
    "scan_all_vulnerabilities",
    "scan_image",
    "scan_stacks",
    "set_container_scheduled_actions",
    "set_default_secret_provider",
    "set_environment_order",
    "set_grid_preferences",
    "set_language_preference",
    "set_minimum_release_age",
    "set_pinned_digest_report",
    "set_preferences",
    "set_stack_tags",
    "set_tag_order",
    "start_container",
    "start_stack",
    "sync_git_repository",
    "tag_image",
    "test_backup_destination",
    "test_environment",
    "test_git_repository",
    "test_ldap_provider",
    "test_notification",
    "test_oidc_provider",
    "test_registry",
    "test_secret_provider",
    "toggle_schedule",
    "toggle_system_schedule",
    "trigger_test_notification",
    "unpause_container",
    "update_backup_config",
    "update_backup_destination",
    "update_config_set",
    "update_environment_disk_warning",
    "update_environment_notification",
    "update_environment_remote_stacks_dir",
    "update_environment_report_settings",
    "update_environment_timezone",
    "update_environment_update_check_settings",
    "update_git_credential",
    "update_git_repository",
    "update_git_stack",
    "update_registry",
    "update_scanner_settings",
    "update_schedule_settings",
    "update_secret_provider",
    "update_semver_settings",
    "update_tag",
    "update_theme_settings",
    "validate_stack_compose",
    "validate_stack_env",
    "verify_backup_destination",
})


def is_read_only_tool(tool_name: str) -> bool:
    """Return True if the tool only performs non-mutating read queries."""
    return tool_name.startswith(_READ_ONLY_PREFIXES) or tool_name in _READ_ONLY_EXACT


def is_destructive_tool(tool_name: str) -> bool:
    """Return True if the tool is destructive (unknown non-read-only tools default to destructive)."""
    if is_read_only_tool(tool_name):
        return False
    if tool_name.startswith(_DESTRUCTIVE_PREFIXES) or tool_name in _DESTRUCTIVE_EXACT:
        return True
    return tool_name not in _NON_DESTRUCTIVE_MUTATORS


def get_tool_annotations(tool_name: str) -> ToolAnnotations:
    """Build MCP ToolAnnotations (readOnlyHint, destructiveHint) for a given tool name."""
    if is_read_only_tool(tool_name):
        return ToolAnnotations(readOnlyHint=True, destructiveHint=False)
    return ToolAnnotations(readOnlyHint=False, destructiveHint=is_destructive_tool(tool_name))


class _AnnotatedToolRegistrar:
    """
    Wraps a FastMCP instance to automatically attach MCP ToolAnnotations
    and skip non-read-only tools when DOCKHAND_READ_ONLY is enabled.
    """

    def __init__(
        self,
        mcp: FastMCP,
        read_only: bool = False,
        disabled_tools: frozenset[str] = frozenset(),
    ):
        self._mcp = mcp
        self._read_only = read_only
        self._disabled_tools = disabled_tools

    def add_tool(
        self,
        fn: Callable[..., Any],
        name: Optional[str] = None,
        title: Optional[str] = None,
        description: Optional[str] = None,
        annotations: Optional[ToolAnnotations] = None,
        **kwargs: Any,
    ) -> None:
        tool_name = name or fn.__name__
        if tool_name in self._disabled_tools:
            return
        if self._read_only and not (
            is_read_only_tool(tool_name) or tool_name in _READ_ONLY_COMPATIBLE
        ):
            return
        default_annotations = (
            ToolAnnotations(readOnlyHint=True, destructiveHint=False)
            if (self._read_only and tool_name in _READ_ONLY_COMPATIBLE)
            else get_tool_annotations(tool_name)
        )
        effective_annotations = annotations or default_annotations
        self._mcp.add_tool(
            fn,
            name=name,
            title=title,
            description=description,
            annotations=effective_annotations,
            **kwargs,
        )

    def tool(
        self,
        name: Optional[str] = None,
        title: Optional[str] = None,
        description: Optional[str] = None,
        annotations: Optional[ToolAnnotations] = None,
        **kwargs: Any,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.add_tool(
                fn,
                name=name,
                title=title,
                description=description,
                annotations=annotations,
                **kwargs,
            )
            return fn

        return decorator

    def __getattr__(self, item: str) -> Any:
        return getattr(self._mcp, item)


def register_all_tools(
    mcp: FastMCP,
    read_only: Optional[bool] = None,
    disabled_tools: Optional[frozenset[str]] = None,
) -> None:
    """Register all tool modules on the FastMCP/MCPServer instance."""
    if read_only is None:
        read_only = os.environ.get("DOCKHAND_READ_ONLY", "false").strip().lower() in ("true", "1", "yes")
    if disabled_tools is None:
        raw_disabled = os.environ.get("DOCKHAND_DISABLE_TOOLS", "")
        disabled_tools = frozenset(t.strip() for t in raw_disabled.split(",") if t.strip())
    registrar: Any = _AnnotatedToolRegistrar(mcp, read_only=read_only, disabled_tools=disabled_tools)
    register_environment_tools(registrar)
    register_system_tools(registrar)
    register_container_tools(registrar)
    register_image_tools(registrar)
    register_stack_tools(registrar)
    register_git_stack_tools(registrar)
    register_git_credential_tools(registrar)
    register_git_repository_tools(registrar)
    register_network_tools(registrar)
    register_volume_tools(registrar)
    register_registry_tools(registrar)
    register_user_tools(registrar)
    register_audit_tools(registrar)
    register_dashboard_tools(registrar)
    register_misc_tools(registrar)
    register_security_tools(registrar)
    register_auth_provider_tools(registrar)
    register_tag_tools(registrar)
    register_backup_tools(registrar)
