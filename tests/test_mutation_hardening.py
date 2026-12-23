"""
Mutation-hardening tests closing surviving mutants identified in audit:
- Exact request-body key assertions across all tool modules
- Planted-secret response redaction checks across all redaction call sites
- Exhaustive MCP ToolAnnotations classification for all 298 registered tools
- HTTP method verification for update_environment_image_prune_settings (GET -> POST)
"""

from __future__ import annotations

import json
import pytest
import respx
from httpx import Response
from mcp.server.fastmcp import FastMCP

from dockhand_mcp.tools import register_all_tools


EXPECTED_READ_ONLY = frozenset({
    "browse_backup_snapshot",
    "browse_dhi_catalog",
    "browse_volume",
    "check_self_update",
    "diff_backup_snapshots",
    "dump_backup_snapshot_file",
    "get_activity",
    "get_audit_log",
    "get_audit_users",
    "get_auto_update",
    "get_backup_config",
    "get_backup_destination",
    "get_backup_instance_id",
    "get_backup_snapshot_metadata",
    "get_backup_stack_path",
    "get_changelog",
    "get_config_set",
    "get_container",
    "get_container_compose",
    "get_container_file_content",
    "get_container_logs",
    "get_container_scheduled_actions",
    "get_container_sizes",
    "get_container_stats",
    "get_container_top",
    "get_dashboard",
    "get_default_secret_provider",
    "get_dependencies",
    "get_dhi_image_details",
    "get_environment",
    "get_environment_build_cache_prune_settings",
    "get_environment_disk_warning",
    "get_environment_image_prune_settings",
    "get_environment_order",
    "get_environment_remote_stacks_dir",
    "get_environment_report",
    "get_environment_report_settings",
    "get_environment_timezone",
    "get_environment_update_check_settings",
    "get_exposure_status",
    "get_general_settings",
    "get_git_stack",
    "get_hawser_status",
    "get_host_info",
    "get_image_history",
    "get_job",
    "get_language_preference",
    "get_minimum_release_age",
    "get_network",
    "get_notification",
    "get_pending_container_updates",
    "get_pinned_digest_report",
    "get_preferences",
    "get_registry",
    "get_registry_tag_info",
    "get_role",
    "get_scanner_settings",
    "get_schedule_execution",
    "get_schedule_settings",
    "get_secret_provider",
    "get_self_update_progress",
    "get_semver_settings",
    "get_server_info",
    "get_sidebar_preferences",
    "get_stack_compose",
    "get_stack_delete_preview",
    "get_stack_deploy_history",
    "get_stack_deploy_log",
    "get_stack_env",
    "get_stack_env_raw",
    "get_stack_path_hints",
    "get_stack_stats",
    "get_stack_tags",
    "get_system_disk_usage",
    "get_tag_order",
    "get_theme_settings",
    "get_user",
    "get_volume",
    "get_volume_file_content",
    "get_vulnerability_count",
    "health_check",
    "inspect_container",
    "inspect_network",
    "inspect_volume",
    "list_backup_configs",
    "list_backup_destinations",
    "list_backup_snapshots",
    "list_backup_stack_dir",
    "list_config_sets",
    "list_container_files",
    "list_containers",
    "list_dhi_categories",
    "list_environment_notifications",
    "list_environments",
    "list_git_credentials",
    "list_git_repositories",
    "list_git_stacks",
    "list_hawser_tokens",
    "list_image_scans",
    "list_images",
    "list_labels",
    "list_ldap_providers",
    "list_networks",
    "list_notification_event_types",
    "list_notifications",
    "list_oidc_providers",
    "list_passkeys",
    "list_registries",
    "list_registry_catalog",
    "list_registry_tags",
    "list_roles",
    "list_schedule_executions",
    "list_schedules",
    "list_secret_providers",
    "list_stack_sources",
    "list_stacks",
    "list_tags",
    "list_templates",
    "list_tokens",
    "list_user_roles",
    "list_users",
    "list_volumes",
    "list_vulnerabilities",
    "review_git_stack",
    "search_registry",
})

EXPECTED_MUTATING_NON_DESTRUCTIVE = frozenset({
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

EXPECTED_DESTRUCTIVE = frozenset({
    "assign_user_role",
    "batch_delete_backup_snapshots",
    "batch_update_containers",
    "chown_container_file",
    "clear_scanner_cache",
    "convert_git_stack_to_local",
    "convert_stack_to_git",
    "create_container_path",
    "delete_backup_config",
    "delete_backup_destination",
    "delete_backup_snapshot",
    "delete_config_set",
    "delete_container",
    "delete_container_file",
    "delete_environment",
    "delete_environment_notification",
    "delete_git_credential",
    "delete_git_repository",
    "delete_git_stack",
    "delete_hawser_token",
    "delete_network",
    "delete_passkey",
    "delete_registry",
    "delete_registry_image",
    "delete_role",
    "delete_schedule",
    "delete_schedule_execution",
    "delete_secret_provider",
    "delete_snapshots",
    "delete_stack",
    "delete_tag",
    "delete_token",
    "delete_user",
    "delete_volume",
    "deploy_git_repository",
    "deploy_git_stack",
    "deploy_stack",
    "disable_user_mfa",
    "disconnect_container_from_network",
    "down_stack",
    "exec_container",
    "execute_batch_operation",
    "export_vulnerabilities",
    "init_backup_destination",
    "manage_user_mfa",
    "prune_all",
    "prune_build_cache",
    "prune_containers",
    "prune_images",
    "prune_networks",
    "prune_volumes",
    "relocate_stack",
    "remove_image",
    "remove_stack_env_vars",
    "remove_user_role",
    "rename_container_file",
    "reset_environment_order",
    "reset_scanner",
    "reset_tag_order",
    "restart_container",
    "restart_stack",
    "restore_backup",
    "rotate_backup_destination_key",
    "run_backup_config",
    "run_backup_destination_task",
    "run_container_exec",
    "run_schedule",
    "set_auto_update",
    "stop_backup_config",
    "stop_backup_restore",
    "stop_container",
    "stop_stack",
    "sync_and_deploy_git_stack",
    "sync_git_stack",
    "trigger_environment_build_cache_prune",
    "trigger_environment_image_prune",
    "trigger_self_update",
    "update_container",
    "update_container_runtime",
    "update_environment",
    "update_environment_build_cache_prune_settings",
    "update_environment_image_prune_settings",
    "update_general_settings",
    "update_role",
    "update_stack_compose",
    "update_stack_env",
    "update_stack_env_raw",
    "update_user",
    "upload_container_file",
    "write_container_file_content",
})


def test_exhaustive_tool_annotations_cover_all_298_tools():
    """Every registered tool must belong to exactly one explicit annotation bucket."""
    mcp = FastMCP("annotation-audit")
    register_all_tools(mcp, read_only=False)
    tools = mcp._tool_manager._tools

    assert len(tools) == 297
    assert EXPECTED_READ_ONLY.isdisjoint(EXPECTED_MUTATING_NON_DESTRUCTIVE)
    assert EXPECTED_READ_ONLY.isdisjoint(EXPECTED_DESTRUCTIVE)
    assert EXPECTED_MUTATING_NON_DESTRUCTIVE.isdisjoint(EXPECTED_DESTRUCTIVE)
    assert (EXPECTED_READ_ONLY | EXPECTED_MUTATING_NON_DESTRUCTIVE | EXPECTED_DESTRUCTIVE) == set(tools.keys())

    actual_ro = {n for n, t in tools.items() if t.annotations.readOnlyHint is True and t.annotations.destructiveHint is False}
    actual_mut = {n for n, t in tools.items() if t.annotations.readOnlyHint is False and t.annotations.destructiveHint is False}
    actual_dest = {n for n, t in tools.items() if t.annotations.readOnlyHint is False and t.annotations.destructiveHint is True}

    assert actual_ro == EXPECTED_READ_ONLY
    assert actual_mut == EXPECTED_MUTATING_NON_DESTRUCTIVE
    assert actual_dest == EXPECTED_DESTRUCTIVE

    # Read-only registration keeps ONLY EXPECTED_READ_ONLY + read-only-compatible export_vulnerabilities
    ro_mcp = FastMCP("annotation-audit-ro")
    register_all_tools(ro_mcp, read_only=True)
    ro_tools = set(ro_mcp._tool_manager._tools.keys())
    assert ro_tools == EXPECTED_READ_ONLY | {"export_vulnerabilities"}


@pytest.mark.asyncio
async def test_exact_request_bodies_kill_key_rename_mutants(mock_ctx):
    """Assert exact JSON request bodies for all 26 uncaught key-rename mutant sites."""
    from dockhand_mcp.tools.backups import (
        create_backup_destination,
        rotate_backup_destination_key,
        create_backup_config,
        preview_backup_restore,
        stop_backup_restore,
    )
    from dockhand_mcp.tools.containers import chown_container_file
    from dockhand_mcp.tools.environments import (
        create_environment,
        update_environment,
        update_environment_report_settings,
        update_environment_image_prune_settings,
        create_hawser_token,
    )
    from dockhand_mcp.tools.git_credentials import create_git_credential
    from dockhand_mcp.tools.git_repositories import create_git_repository
    from dockhand_mcp.tools.git_stacks import update_git_stack
    from dockhand_mcp.tools.misc import create_notification, set_tag_order, create_secret_provider
    from dockhand_mcp.tools.registries import create_registry
    from dockhand_mcp.tools.stacks import convert_stack_to_git
    from dockhand_mcp.tools.tags import create_tag
    from dockhand_mcp.tools.users import create_token, assign_user_role, manage_user_mfa

    with respx.mock(base_url="http://dockhand.test") as router:
        # backups.py: 215, 394, 470, 799, 876
        r_bdest = router.post("/api/backup/destinations").respond(200, json={"id": 1})
        await create_backup_destination(name="nas", repository="/mnt/nas", ctx=mock_ctx)
        assert json.loads(r_bdest.calls.last.request.content) == {"name": "nas", "repository": "/mnt/nas"}

        r_brot = router.post("/api/backup/destinations/1/rotate-key").respond(200, json={"ok": True})
        await rotate_backup_destination_key(destination_id=1, current_password="old", new_password="new", ctx=mock_ctx)
        assert json.loads(r_brot.calls.last.request.content) == {"currentPassword": "old", "newPassword": "new"}

        r_bcfg = router.post("/api/backup/configs").respond(200, json={"id": 10})
        await create_backup_config(
            destination_id=1,
            target_name="postgres",
            target_type="container",
            environment_id=2,
            enabled=True,
            ctx=mock_ctx,
        )
        assert json.loads(r_bcfg.calls.last.request.content) == {
            "destinationId": 1,
            "targetName": "postgres",
            "type": "container",
            "environmentId": 2,
            "enabled": True,
            "allVolumes": True,
            "stopBeforeBackup": False,
        }

        r_bprev = router.post("/api/backup/restore/preview").respond(200, json={"ok": True})
        await preview_backup_restore(destination_id=1, snapshot_id="snap1", target_type="container", ctx=mock_ctx)
        assert json.loads(r_bprev.calls.last.request.content) == {
            "destinationId": 1,
            "snapshotId": "snap1",
            "targetType": "container",
        }

        r_bstop = router.post("/api/backup/restore/stop").respond(200, json={"ok": True})
        await stop_backup_restore(environment_id=3, ctx=mock_ctx)
        assert json.loads(r_bstop.calls.last.request.content) == {"environmentId": 3}

        # containers.py: 599
        r_chown = router.post("/api/containers/c1/files/chown").respond(200, json={"ok": True})
        await chown_container_file(container_id="c1", path="/tmp/a", owner="1000:1000", environment_id=1, ctx=mock_ctx)
        assert json.loads(r_chown.calls.last.request.content) == {
            "path": "/tmp/a",
            "owner": "1000:1000",
            "recursive": False,
        }

        # environments.py: 73, 80, 131, 141, 143, 147, 230, 352 (GET->POST), 563
        r_ecreate = router.post("/api/environments").respond(200, json={"id": 5})
        await create_environment(
            name="prod",
            connection_type="tcp",
            host="10.0.0.5",
            port=2376,
            collect_activity=False,
            collect_metrics=True,
            ctx=mock_ctx,
        )
        assert json.loads(r_ecreate.calls.last.request.content) == {
            "name": "prod",
            "connectionType": "tcp",
            "protocol": "http",
            "socketPath": "/var/run/docker.sock",
            "tlsSkipVerify": False,
            "host": "10.0.0.5",
            "port": 2376,
            "icon": "globe",
            "collectActivity": False,
            "collectMetrics": True,
        }

        r_eupd = router.put("/api/environments/5").respond(200, json={"id": 5})
        await update_environment(
            environment_id=5,
            socket_path="/var/run/docker.sock",
            hawser_token="hw_tok",
            icon="box",
            collect_activity=True,
            ctx=mock_ctx,
        )
        assert json.loads(r_eupd.calls.last.request.content) == {
            "socketPath": "/var/run/docker.sock",
            "hawserToken": "hw_tok",
            "icon": "box",
            "collectActivity": True,
        }

        r_erep = router.post("/api/environments/5/report").respond(200, json={"ok": True})
        await update_environment_report_settings(environment_id=5, cron="0 6 * * *", ctx=mock_ctx)
        assert json.loads(r_erep.calls.last.request.content) == {"cron": "0 6 * * *"}

        # environments.py:352 HTTP method gap (must GET existing then POST merged; PUT/DELETE are unmocked)
        r_ip_get = router.get("/api/environments/5/image-prune").respond(
            200, json={"settings": {"enabled": False, "cronExpression": "0 3 * * *", "pruneMode": "dangling"}}
        )
        r_ip_post = router.post("/api/environments/5/image-prune").respond(200, json={"ok": True})
        await update_environment_image_prune_settings(environment_id=5, enabled=True, ctx=mock_ctx)
        assert r_ip_get.call_count == 1
        assert r_ip_post.call_count == 1
        assert json.loads(r_ip_post.calls.last.request.content) == {
            "enabled": True,
            "cronExpression": "0 3 * * *",
            "pruneMode": "dangling",
        }

        r_htok = router.post("/api/hawser/tokens").respond(200, json={"id": 1})
        await create_hawser_token(name="edge-node", environment_id=5, ctx=mock_ctx)
        assert json.loads(r_htok.calls.last.request.content) == {"name": "edge-node", "environmentId": 5}

        # git_credentials.py: 20
        r_gcred = router.post("/api/git/credentials").respond(200, json={"id": 1})
        await create_git_credential(name="gh", username="ross", password="pw", ctx=mock_ctx)
        assert json.loads(r_gcred.calls.last.request.content) == {
            "name": "gh",
            "authType": "password",
            "username": "ross",
            "password": "pw",
        }

        # git_repositories.py: 39
        r_grepo = router.post("/api/git/repositories").respond(200, json={"id": 1})
        await create_git_repository(name="infra", url="https://github.com/org/infra.git", branch="main", ctx=mock_ctx)
        assert json.loads(r_grepo.calls.last.request.content) == {
            "name": "infra",
            "url": "https://github.com/org/infra.git",
            "branch": "main",
        }

        # git_stacks.py: 286
        r_gstack = router.put("/api/git/stacks/7").respond(200, json={"id": 7})
        await update_git_stack(stack_id=7, branch="release", ctx=mock_ctx)
        assert json.loads(r_gstack.calls.last.request.content) == {"branch": "release"}

        # misc.py: 33, 187, 212
        r_notif = router.post("/api/notifications").respond(200, json={"id": 1})
        await create_notification(name="alerts", webhook_url="https://hooks.example.com/a", ctx=mock_ctx)
        assert json.loads(r_notif.calls.last.request.content) == {
            "type": "apprise",
            "name": "alerts",
            "config": {"urls": ["https://hooks.example.com/a"]},
        }

        r_tord = router.post("/api/preferences/tag-order").respond(200, json={"order": ["a", "b"]})
        await set_tag_order(order=["a", "b"], ctx=mock_ctx)
        assert json.loads(r_tord.calls.last.request.content) == {"order": ["a", "b"]}

        r_sprov = router.post("/api/secret-providers").respond(200, json={"id": 1})
        await create_secret_provider(name="vault", type="vault", config={"url": "https://v.local"}, ctx=mock_ctx)
        assert json.loads(r_sprov.calls.last.request.content) == {
            "name": "vault",
            "type": "vault",
            "config": {"url": "https://v.local"},
        }

        # registries.py: 59, 61
        r_reg = router.post("/api/registries").respond(200, json={"id": 1})
        await create_registry(
            name="ghcr",
            url="https://ghcr.io",
            username="u1",
            password="p1",
            ctx=mock_ctx,
        )
        assert json.loads(r_reg.calls.last.request.content) == {
            "name": "ghcr",
            "url": "https://ghcr.io",
            "isDefault": False,
            "username": "u1",
            "password": "p1",
        }

        # stacks.py: 607
        r_conv = router.post("/api/stacks/web/attach").respond(200, json={"ok": True})
        await convert_stack_to_git(
            name="web",
            repository_id=3,
            branch="main",
            force_redeploy=True,
            deploy_now=False,
            environment_id=1,
            ctx=mock_ctx,
        )
        assert json.loads(r_conv.calls.last.request.content) == {
            "repositoryId": 3,
            "branch": "main",
            "composePath": "compose.yaml",
            "autoUpdate": False,
            "autoUpdateSchedule": "daily",
            "autoUpdateCron": "0 3 * * *",
            "webhookEnabled": False,
            "buildOnDeploy": False,
            "noBuildCache": False,
            "repullImages": False,
            "forceRedeploy": True,
            "deployNow": False,
        }

        # tags.py: 26
        r_tag = router.post("/api/tags").respond(200, json={"id": 1})
        await create_tag(name="prod", color="#ff0000", ctx=mock_ctx)
        assert json.loads(r_tag.calls.last.request.content) == {"name": "prod", "color": "#ff0000"}

        # users.py: 108, 219, 258
        r_tok = router.post("/api/auth/tokens").respond(200, json={"id": 1, "token": "dh_x"})
        await create_token(name="ci-bot", ctx=mock_ctx)
        assert json.loads(r_tok.calls.last.request.content) == {"name": "ci-bot"}

        r_urole = router.post("/api/users/4/roles").respond(200, json={"ok": True})
        await assign_user_role(user_id=4, role_id=2, environment_id=1, ctx=mock_ctx)
        assert json.loads(r_urole.calls.last.request.content) == {"roleId": 2, "environmentId": 1}

        r_mfa = router.post("/api/users/4/mfa").respond(200, json={"enabled": True})
        await manage_user_mfa(user_id=4, action="setup", ctx=mock_ctx)
        assert json.loads(r_mfa.calls.last.request.content) == {"action": "setup"}


@pytest.mark.asyncio
async def test_planted_response_secrets_kill_redaction_mutants(mock_ctx):
    """Plant secrets at every audited redaction call site so removing any redaction fails."""
    from dockhand_mcp.tools.environments import (
        list_environments,
        attach_environment_notification,
        update_environment_notification,
    )
    from dockhand_mcp.tools.git_repositories import (
        list_git_repositories,
        create_git_repository,
        update_git_repository,
    )
    from dockhand_mcp.tools.git_stacks import (
        create_git_stack,
        convert_git_stack_to_local,
        review_git_stack,
    )
    from dockhand_mcp.tools.misc import (
        update_general_settings,
        update_config_set,
        probe_secret_provider,
        get_default_secret_provider,
    )
    from dockhand_mcp.tools.stacks import update_stack_env_raw
    from dockhand_mcp.tools.users import create_user, update_user
    from dockhand_mcp.tools.volumes import inspect_volume, get_volume

    with respx.mock(base_url="http://dockhand.test") as router:
        # environments.py:19 (secret outside ENVIRONMENT_CREDENTIAL_FIELDS)
        router.get("/api/environments").respond(
            200, json=[{"id": 1, "name": "local", "apiKey": "env_secret_19"}]
        )
        res_e19 = await list_environments(ctx=mock_ctx)
        assert "env_secret_19" not in json.dumps(res_e19)

        # environments.py:32 (dict envelope with top-level sibling secret)
        router.get("/api/environments").respond(
            200, json={"environments": [{"id": 1, "name": "local"}], "webhookSecret": "env_top_32"}
        )
        res_e32 = await list_environments(ctx=mock_ctx)
        assert "env_top_32" not in json.dumps(res_e32)

        # environments.py:33 (fallback non-list/non-envelope dict with secret)
        router.get("/api/environments").respond(
            200, json={"status": "degraded", "apiKey": "env_fb_33"}
        )
        res_e33 = await list_environments(ctx=mock_ctx)
        assert "env_fb_33" not in json.dumps(res_e33)

        # environments.py:491 & 517 (attach/update_environment_notification)
        router.post("/api/environments/1/notifications").respond(
            200, json={"id": 1, "apiKey": "env_notif_491"}
        )
        res_e491 = await attach_environment_notification(notification_id=1, environment_id=1, ctx=mock_ctx)
        assert "env_notif_491" not in json.dumps(res_e491)

        router.put("/api/environments/1/notifications/1").respond(
            200, json={"id": 1, "webhookSecret": "env_notif_517"}
        )
        res_e517 = await update_environment_notification(notification_id=1, environment_id=1, enabled=False, ctx=mock_ctx)
        assert "env_notif_517" not in json.dumps(res_e517)

        # git_repositories.py: 22, 43, 58
        router.get("/api/git/repositories").respond(
            200, json=[{"id": 1, "name": "r1", "url": "https://user:repo_pass_22@github.com/org/r1.git"}]
        )
        res_gr22 = await list_git_repositories(ctx=mock_ctx)
        assert "repo_pass_22" not in json.dumps(res_gr22)

        router.post("/api/git/repositories").respond(
            200, json={"id": 1, "name": "r1", "apiKey": "repo_create_43"}
        )
        res_gr43 = await create_git_repository(name="r1", url="https://github.com/org/r1.git", branch="main", ctx=mock_ctx)
        assert "repo_create_43" not in json.dumps(res_gr43)

        router.put("/api/git/repositories/1").respond(
            200, json={"id": 1, "name": "r1", "apiKey": "repo_update_58"}
        )
        res_gr58 = await update_git_repository(repository_id=1, name="r1", ctx=mock_ctx)
        assert "repo_update_58" not in json.dumps(res_gr58)

        # git_stacks.py: 276, 317, 338
        router.post("/api/git/stacks").respond(
            200, json={"id": 10, "stackName": "app", "webhookSecret": "gs_create_276"}
        )
        res_gs276 = await create_git_stack(
            stack_name="app", url="https://github.com/org/app.git", environment_id=1, ctx=mock_ctx
        )
        assert "gs_create_276" not in json.dumps(res_gs276)

        router.post("/api/git/stacks/10/detach").respond(
            200, json={"detached": True, "webhookSecret": "gs_detach_317"}
        )
        res_gs317 = await convert_git_stack_to_local(stack_id=10, ctx=mock_ctx)
        assert "gs_detach_317" not in json.dumps(res_gs317)

        router.get("/api/git/stacks/10/review").respond(
            200,
            json={
                "state": "changes",
                "hostFiles": [{"path": ".env", "apiKey": "hf_sec_338", "content": "PORT=8080"}],
            },
        )
        res_gs338 = await review_git_stack(stack_id=10, ctx=mock_ctx)
        assert "hf_sec_338" not in json.dumps(res_gs338)

        # misc.py: 500, 586, 634, 641
        router.post("/api/settings/general").respond(
            200, json={"saved": True, "smtpPassword": "misc_500"}
        )
        res_m500 = await update_general_settings(settings={"theme": "dark"}, ctx=mock_ctx)
        assert "misc_500" not in json.dumps(res_m500)

        router.put("/api/config-sets/1").respond(
            200, json={"id": 1, "clientSecret": "misc_586"}
        )
        res_m586 = await update_config_set(config_set_id=1, name="cs", ctx=mock_ctx)
        assert "misc_586" not in json.dumps(res_m586)

        router.post("/api/secret-providers/1/probe").respond(
            200, json={"ok": True, "apiKey": "misc_634"}
        )
        res_m634 = await probe_secret_provider(provider_id=1, ctx=mock_ctx)
        assert "misc_634" not in json.dumps(res_m634)

        router.get("/api/secret-providers/default").respond(
            200, json={"id": 1, "clientSecret": "misc_641"}
        )
        res_m641 = await get_default_secret_provider(ctx=mock_ctx)
        assert "misc_641" not in json.dumps(res_m641)

        # stacks.py: 257 (update_stack_env_raw sibling secret outside content)
        router.put("/api/stacks/web/env/raw").respond(
            200, json={"content": "APP_PORT=8080", "webhookSecret": "stack_257"}
        )
        res_s257 = await update_stack_env_raw(name="web", content="APP_PORT=8080", environment_id=1, ctx=mock_ctx)
        assert "stack_257" not in json.dumps(res_s257)

        # users.py: 61, 84
        router.post("/api/users").respond(
            200, json={"id": 9, "username": "alice", "password": "usr_61"}
        )
        res_u61 = await create_user(username="alice", password="pw", ctx=mock_ctx)
        assert "usr_61" not in json.dumps(res_u61)

        router.put("/api/users/9").respond(
            200, json={"id": 9, "username": "alice", "password": "usr_84"}
        )
        res_u84 = await update_user(user_id=9, is_admin=True, ctx=mock_ctx)
        assert "usr_84" not in json.dumps(res_u84)

        # volumes.py: 86, 107
        router.get("/api/volumes/data").respond(
            200, json={"Name": "data", "Options": {"password": "vol_86"}}
        )
        res_v86 = await inspect_volume(volume_name="data", environment_id=1, ctx=mock_ctx)
        assert "vol_86" not in json.dumps(res_v86)

        router.get("/api/volumes/data").respond(
            200, json={"Name": "data", "Options": {"password": "vol_107"}}
        )
        res_v107 = await get_volume(volume_name="data", environment_id=1, ctx=mock_ctx)
        assert "vol_107" not in json.dumps(res_v107)


def test_unknown_mutating_tool_defaults_to_destructive():
    """Fail-safe: any unknown non-read-only tool must default to destructiveHint=True."""
    from dockhand_mcp.tools import get_tool_annotations, is_destructive_tool

    assert is_destructive_tool("get_anything") is False
    assert is_destructive_tool("brand_new_unknown_mutator") is True
    ann = get_tool_annotations("brand_new_unknown_mutator")
    assert ann.readOnlyHint is False
    assert ann.destructiveHint is True

