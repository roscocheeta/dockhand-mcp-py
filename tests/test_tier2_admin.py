"""
Unit tests for Tier 2 admin, diagnostics, registry, RBAC, Hawser, and helper API tools.
"""

import json
import pytest
import respx
from httpx import Response


class MockContext:
    def __init__(self, client):
        class LifespanContext:
            def __init__(self, c):
                self.lifespan_context = {"dockhand": c}

        self.request_context = LifespanContext(client)


@pytest.fixture
def mock_ctx(mock_client):
    return MockContext(mock_client)


@pytest.mark.asyncio
async def test_rbac_roles_user_roles_and_mfa(mock_client, mock_ctx):
    from dockhand_mcp.tools.users import (
        list_roles,
        get_role,
        create_role,
        update_role,
        delete_role,
        list_user_roles,
        assign_user_role,
        remove_user_role,
        manage_user_mfa,
        disable_user_mfa,
    )
    from dockhand_mcp.tools import get_tool_annotations

    assert get_tool_annotations("list_roles").readOnlyHint is True
    assert get_tool_annotations("delete_role").destructiveHint is True
    assert get_tool_annotations("remove_user_role").destructiveHint is True
    assert get_tool_annotations("manage_user_mfa").destructiveHint is True
    assert get_tool_annotations("disable_user_mfa").destructiveHint is True

    with respx.mock:
        respx.get("http://dockhand.test/api/roles").mock(return_value=Response(200, json=[{"id": 1, "name": "viewer"}]))
        respx.get("http://dockhand.test/api/roles/1").mock(return_value=Response(200, json={"id": 1, "name": "viewer"}))
        cr_role = respx.post("http://dockhand.test/api/roles").mock(return_value=Response(200, json={"id": 2, "name": "ops"}))
        up_role = respx.put("http://dockhand.test/api/roles/2").mock(return_value=Response(200, json={"id": 2, "name": "ops2"}))
        respx.delete("http://dockhand.test/api/roles/2").mock(return_value=Response(200, json={"deleted": True}))
        respx.get("http://dockhand.test/api/users/5/roles").mock(return_value=Response(200, json=[{"roleId": 1}]))
        as_role = respx.post("http://dockhand.test/api/users/5/roles").mock(return_value=Response(200, json={"assigned": True}))
        rm_role = respx.delete("http://dockhand.test/api/users/5/roles").mock(return_value=Response(200, json={"removed": True}))
        respx.post("http://dockhand.test/api/users/5/mfa").mock(
            return_value=Response(
                200,
                json={
                    "enabled": True,
                    "secret": "JBSWY3DPEHPK3PXP",
                    "otpauthUrl": "otpauth://totp/dockhand:admin?secret=JBSWY3DPEHPK3PXP",
                    "qrCode": "data:image/png;base64,AAA",
                    "qrDataUrl": "data:image/png;base64,BBB",
                    "recoveryCodes": ["code1", "code2"],
                    "backupCodes": ["bk1", "bk2"],
                },
            )
        )
        respx.delete("http://dockhand.test/api/users/5/mfa").mock(return_value=Response(200, json={"disabled": True}))

        assert (await list_roles(ctx=mock_ctx))[0]["name"] == "viewer"
        assert (await get_role(1, ctx=mock_ctx))["name"] == "viewer"
        assert (await create_role("ops", {"containers": ["view"]}, ctx=mock_ctx, description="Ops", environment_ids=[1]))["id"] == 2
        assert cr_role.called
        assert (await update_role(2, ctx=mock_ctx, name="ops2", description="d", permissions={}, environment_ids=[1]))["name"] == "ops2"
        assert up_role.called
        assert (await delete_role(2, ctx=mock_ctx))["deleted"] is True

        assert (await list_user_roles(5, ctx=mock_ctx))[0]["roleId"] == 1
        assert (await assign_user_role(5, 2, ctx=mock_ctx, environment_id=1))["assigned"] is True
        assert as_role.called
        assert (await remove_user_role(5, 2, ctx=mock_ctx, environment_id=1))["removed"] is True
        assert rm_role.called

        mfa = await manage_user_mfa(5, "Setup", ctx=mock_ctx, token="123456")
        assert mfa["secret"] == "***REDACTED***"
        assert mfa["otpauthUrl"] == "***REDACTED***"
        assert mfa["qrCode"] == "***REDACTED***"
        assert mfa["qrDataUrl"] == "***REDACTED***"
        assert mfa["recoveryCodes"] == "***REDACTED***"
        assert mfa["backupCodes"] == "***REDACTED***"
        assert (await disable_user_mfa(5, ctx=mock_ctx))["disabled"] is True

    for bad_call in (
        get_role(0, ctx=mock_ctx),
        create_role(" ", {}, ctx=mock_ctx),
        update_role(0, ctx=mock_ctx, name="x"),
        update_role(1, ctx=mock_ctx),
        delete_role(0, ctx=mock_ctx),
        list_user_roles(0, ctx=mock_ctx),
        assign_user_role(0, 1, ctx=mock_ctx),
        assign_user_role(1, 0, ctx=mock_ctx),
        remove_user_role(0, 1, ctx=mock_ctx),
        remove_user_role(1, 0, ctx=mock_ctx),
        manage_user_mfa(0, "setup", ctx=mock_ctx),
        manage_user_mfa(1, "bad", ctx=mock_ctx),
        disable_user_mfa(0, ctx=mock_ctx),
    ):
        with pytest.raises(ValueError):
            await bad_call


@pytest.mark.asyncio
async def test_hawser_and_registry_search_tags_delete(mock_client, mock_ctx):
    from dockhand_mcp.tools.environments import (
        get_hawser_status,
        list_hawser_tokens,
        create_hawser_token,
        delete_hawser_token,
    )
    from dockhand_mcp.tools.registries import (
        search_registry,
        list_registry_catalog,
        list_registry_tags,
        get_registry_tag_info,
        delete_registry_image,
    )

    with respx.mock:
        respx.get("http://dockhand.test/api/hawser/connect").mock(return_value=Response(200, json={"connected": []}))
        respx.get("http://dockhand.test/api/hawser/tokens").mock(
            return_value=Response(200, json=[{"id": 1, "prefix": "hws_", "hawserToken": "leak"}])
        )
        cr_ht = respx.post("http://dockhand.test/api/hawser/tokens").mock(
            return_value=Response(200, json={"id": 2, "name": "edge-1"})
        )
        respx.delete("http://dockhand.test/api/hawser/tokens?id=2").mock(return_value=Response(200, json={"revoked": True}))

        respx.get("http://dockhand.test/api/registry/search?term=nginx&limit=10&registry=3").mock(
            return_value=Response(200, json={"results": [{"name": "nginx"}]})
        )
        respx.get("http://dockhand.test/api/registry/catalog?registry=3&last=app").mock(
            return_value=Response(200, json={"repositories": ["nginx"]})
        )
        respx.get("http://dockhand.test/api/registry/tags?image=nginx&page=2&pageSize=10&registry=3").mock(
            return_value=Response(200, json={"tags": ["latest"]})
        )
        respx.get("http://dockhand.test/api/registry/tag-info?image=nginx&tag=latest&registry=3").mock(
            return_value=Response(200, json={"size": 12345})
        )
        respx.delete("http://dockhand.test/api/registry/image?registry=3&image=nginx&tag=old").mock(
            return_value=Response(200, json={"deleted": True})
        )

        assert (await get_hawser_status(ctx=mock_ctx))["connected"] == []
        htoks = await list_hawser_tokens(ctx=mock_ctx)
        assert htoks[0]["hawserToken"] == "***REDACTED***"
        assert (await create_hawser_token("edge-1", ctx=mock_ctx, environment_id=1, expires_at="2027-01-01"))["id"] == 2
        assert cr_ht.called
        assert (await delete_hawser_token(2, ctx=mock_ctx))["revoked"] is True

        assert (await search_registry("nginx", ctx=mock_ctx, registry_id=3, limit=10))["results"][0]["name"] == "nginx"
        assert (await list_registry_catalog(3, ctx=mock_ctx, last="app"))["repositories"] == ["nginx"]
        assert (await list_registry_tags("nginx", ctx=mock_ctx, registry_id=3, page=2, page_size=10))["tags"] == ["latest"]
        assert (await get_registry_tag_info("nginx", "latest", ctx=mock_ctx, registry_id=3))["size"] == 12345
        assert (await delete_registry_image(3, "nginx", "old", ctx=mock_ctx))["deleted"] is True

    for bad_call in (
        create_hawser_token(" ", ctx=mock_ctx),
        delete_hawser_token(0, ctx=mock_ctx),
        search_registry(" ", ctx=mock_ctx),
        search_registry("nginx", ctx=mock_ctx, limit=0),
        list_registry_catalog(0, ctx=mock_ctx),
        list_registry_tags(" ", ctx=mock_ctx),
        list_registry_tags("nginx", ctx=mock_ctx, page=0),
        list_registry_tags("nginx", ctx=mock_ctx, page_size=0),
        get_registry_tag_info(" ", "latest", ctx=mock_ctx),
        get_registry_tag_info("nginx", " ", ctx=mock_ctx),
        delete_registry_image(0, "nginx", "old", ctx=mock_ctx),
        delete_registry_image(3, " ", "old", ctx=mock_ctx),
        delete_registry_image(3, "nginx", " ", ctx=mock_ctx),
    ):
        with pytest.raises(ValueError):
            await bad_call


@pytest.mark.asyncio
async def test_diagnostics_stacks_config_sets_secrets_and_notifications(mock_client, mock_ctx):
    from dockhand_mcp.tools.system import get_dependencies, get_exposure_status, dismiss_exposure_warning
    from dockhand_mcp.tools.stacks import validate_stack_compose, scan_stacks, list_stack_sources
    from dockhand_mcp.tools.misc import (
        get_config_set,
        update_config_set,
        delete_config_set,
        test_secret_provider,
        probe_secret_provider,
        get_default_secret_provider,
        set_default_secret_provider,
        test_notification,
        list_notification_event_types,
        trigger_test_notification,
    )

    with respx.mock:
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(200, json=[{"id": 1, "name": "local", "isDefault": True}])
        )
        respx.get("http://dockhand.test/api/dependencies").mock(return_value=Response(200, json=[{"name": "trivy"}]))
        respx.get("http://dockhand.test/api/exposure-status").mock(return_value=Response(200, json={"exposed": False}))
        respx.post("http://dockhand.test/api/exposure-status").mock(return_value=Response(200, json={"dismissed": True}))

        val_route = respx.post("http://dockhand.test/api/stacks/web/validate?env=1").mock(return_value=Response(200, json={"findings": []}))
        respx.post("http://dockhand.test/api/stacks/scan").mock(return_value=Response(200, json={"stacks": []}))
        respx.get("http://dockhand.test/api/stacks/sources?env=1").mock(return_value=Response(200, json=[{"stackName": "web"}]))

        respx.get("http://dockhand.test/api/config-sets/4").mock(return_value=Response(200, json={"id": 4, "password": "leak"}))
        cs_put = respx.put("http://dockhand.test/api/config-sets/4").mock(return_value=Response(200, json={"id": 4, "name": "cs2"}))
        respx.delete("http://dockhand.test/api/config-sets/4").mock(return_value=Response(200, json={"deleted": True}))

        respx.post("http://dockhand.test/api/secret-providers/6/test").mock(return_value=Response(200, json={"ok": True, "token": "leak"}))
        pr_route = respx.post("http://dockhand.test/api/secret-providers/6/probe").mock(return_value=Response(200, json={"keys": ["DB_PASS"]}))
        respx.get("http://dockhand.test/api/secret-providers/default").mock(return_value=Response(200, json={"providerId": 6}))
        respx.put("http://dockhand.test/api/secret-providers/default").mock(return_value=Response(200, json={"providerId": None}))

        respx.post("http://dockhand.test/api/notifications/8/test").mock(return_value=Response(200, json={"sent": True}))
        respx.get("http://dockhand.test/api/notifications/trigger-test").mock(return_value=Response(200, json={"events": ["update"]}))
        nt_post = respx.post("http://dockhand.test/api/notifications/trigger-test").mock(return_value=Response(200, json={"triggered": True}))

        assert (await get_dependencies(ctx=mock_ctx))[0]["name"] == "trivy"
        assert (await get_exposure_status(ctx=mock_ctx))["exposed"] is False
        assert (await dismiss_exposure_warning(ctx=mock_ctx))["dismissed"] is True

        assert (await validate_stack_compose("web", "services: {}", ctx=mock_ctx, env_vars=[{"key": "TAG", "value": "1.2"}]))["findings"] == []
        assert json.loads(val_route.calls.last.request.content)["envVars"] == {"TAG": "1.2"}
        assert (await validate_stack_compose("web", "services: {}", ctx=mock_ctx, env_vars={"TAG": "2.0"}))["findings"] == []
        assert json.loads(val_route.calls.last.request.content)["envVars"] == {"TAG": "2.0"}
        assert (await scan_stacks(ctx=mock_ctx, path="/opt/stacks"))["stacks"] == []
        assert (await list_stack_sources(ctx=mock_ctx))[0]["stackName"] == "web"

        cs = await get_config_set(4, ctx=mock_ctx)
        assert cs["password"] == "***REDACTED***"
        assert (await update_config_set(4, ctx=mock_ctx, name="cs2", env_vars={"A": "1"}, labels={"k": "v"}))["name"] == "cs2"
        cs_body = json.loads(cs_put.calls.last.request.content)
        assert cs_body["envVars"] == [{"key": "A", "value": "1"}]
        assert cs_body["labels"] == [{"key": "k", "value": "v"}]
        assert (await delete_config_set(4, ctx=mock_ctx))["deleted"] is True

        sp_t = await test_secret_provider(6, ctx=mock_ctx, config={"host": "vault.local"})
        assert sp_t["token"] == "***REDACTED***"
        assert (await probe_secret_provider(6, ctx=mock_ctx, selector="prod", refs=["bwv://a"], stack="web"))["keys"] == ["DB_PASS"]
        assert json.loads(pr_route.calls.last.request.content)["env"] == 1
        assert (await probe_secret_provider(6, ctx=mock_ctx, environment_id=2))["keys"] == ["DB_PASS"]
        assert json.loads(pr_route.calls.last.request.content)["env"] == 2
        assert (await get_default_secret_provider(ctx=mock_ctx))["providerId"] == 6
        assert (await set_default_secret_provider(None, ctx=mock_ctx))["providerId"] is None

        assert (await test_notification(8, ctx=mock_ctx))["sent"] is True
        assert (await list_notification_event_types(ctx=mock_ctx))["events"] == ["update"]
        assert (await trigger_test_notification("update", ctx=mock_ctx, environment_id=1))["triggered"] is True
        assert "title" in json.loads(nt_post.calls.last.request.content)["payload"]
        assert (await trigger_test_notification("update", ctx=mock_ctx, payload={"title": "T", "message": "M"}))["triggered"] is True

    for bad_call in (
        validate_stack_compose(" ", "services: {}", ctx=mock_ctx),
        validate_stack_compose("web", " ", ctx=mock_ctx),
        get_config_set(0, ctx=mock_ctx),
        update_config_set(0, ctx=mock_ctx, name="x"),
        update_config_set(4, ctx=mock_ctx),
        delete_config_set(0, ctx=mock_ctx),
        test_secret_provider(0, ctx=mock_ctx),
        probe_secret_provider(0, ctx=mock_ctx),
        set_default_secret_provider(0, ctx=mock_ctx),
        test_notification(0, ctx=mock_ctx),
        trigger_test_notification(" ", ctx=mock_ctx),
        trigger_test_notification("update", ctx=mock_ctx, payload={"title": "only"}),
    ):
        with pytest.raises(ValueError):
            await bad_call
