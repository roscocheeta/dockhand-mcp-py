"""
Phase 5 redaction gap tests — written first to verify each leak fails before the fix.
"""

from __future__ import annotations

import pytest
import respx
from httpx import Response

from dockhand_mcp.client import DockhandClient
from dockhand_mcp.utils import (
    clean_container_inspect,
    compact_container_inspect,
    filter_labels,
    redact_env_text,
    redact_sensitive_dict,
    redact_url_credentials,
)


class MockContext:
    def __init__(self, client: DockhandClient) -> None:
        class _Lifespan:
            def __init__(self, c: DockhandClient) -> None:
                self.lifespan_context = {"dockhand": c}

        self.request_context = _Lifespan(client)


@pytest.mark.asyncio
async def test_logs_and_exec_redact_before_truncating(mock_client):
    from dockhand_mcp.tools.containers import get_container_logs, run_container_exec

    ctx = MockContext(mock_client)
    with respx.mock:
        respx.get("http://dockhand.test/api/containers/c1/logs?env=1&tail=100").mock(
            return_value=Response(
                200,
                json={"logs": "2026-12-01T00:00:00Z INFO DB_PASSWORD=log_secret_123\n2026-12-01T00:00:01Z Authorization: Bearer eyJsecret\n"},
            )
        )
        logs = await get_container_logs(1, "c1", ctx=ctx)
        assert "log_secret_123" not in logs
        assert "eyJsecret" not in logs
        assert "***REDACTED***" in logs

        respx.post("http://dockhand.test/api/containers/c1/exec/run?envId=1").mock(
            return_value=Response(
                200,
                json={
                    "stdout": "DB_PASSWORD=exec_secret_456\n" + ("X" * 200),
                    "stderr": "Authorization: Bearer exec_bearer_789\n",
                },
            )
        )
        exec_res = await run_container_exec(
            container_id="c1", cmd=["env"], environment_id=1, ctx=ctx, max_bytes=64
        )
        assert "exec_secret_456" not in exec_res["stdout"]
        assert "***REDACTED***" in exec_res["stdout"]
        assert "exec_bearer_789" not in exec_res["stderr"]
        assert "***REDACTED***" in exec_res["stderr"]


@pytest.mark.asyncio
async def test_file_readers_redact_non_config_extensions(mock_client):
    from dockhand_mcp.tools.backups import dump_backup_snapshot_file
    from dockhand_mcp.tools.containers import get_container_file_content
    from dockhand_mcp.tools.volumes import get_volume_file_content

    ctx = MockContext(mock_client)
    script_text = "#!/bin/sh\nexport DB_PASSWORD=script_secret_999\ncurl -H 'Authorization: Bearer sh_tok' https://example.com\n"
    with respx.mock:
        respx.get("http://dockhand.test/api/containers/c1/files/content?env=1&path=%2Fapp%2Frun.sh").mock(
            return_value=Response(200, text=script_text)
        )
        c_content = await get_container_file_content(1, "c1", "/app/run.sh", ctx=ctx)
        assert "script_secret_999" not in c_content
        assert "sh_tok" not in c_content
        assert "***REDACTED***" in c_content

        respx.get("http://dockhand.test/api/volumes/v1/browse/content?env=1&path=%2Fapp%2Frun.sh").mock(
            return_value=Response(200, text=script_text)
        )
        v_content = await get_volume_file_content("v1", "/app/run.sh", ctx=ctx, environment_id=1)
        assert "script_secret_999" not in v_content["content"]
        assert "sh_tok" not in v_content["content"]

        respx.get("http://dockhand.test/api/backup/snapshots/snap1/dump?destinationId=1&path=%2Fapp%2Frun.sh").mock(
            return_value=Response(200, text=script_text)
        )
        b_content = await dump_backup_snapshot_file("snap1", 1, "/app/run.sh", ctx=ctx)
        assert "script_secret_999" not in b_content["content"]
        assert "sh_tok" not in b_content["content"]


def test_redact_env_text_yaml_lists_under_secret_keys():
    yaml_inline = "password: [hunter2, backup_pass]\nnormal: [a, b]\n"
    out_inline = redact_env_text(yaml_inline)
    assert "hunter2" not in out_inline
    assert "backup_pass" not in out_inline
    assert "normal: [a, b]" in out_inline

    yaml_block = "passwords:\n  - secret_one\n  - secret_two\nhosts:\n  - web1\n"
    out_block = redact_env_text(yaml_block)
    assert "secret_one" not in out_block
    assert "secret_two" not in out_block
    assert "  - ***REDACTED***" in out_block
    assert "  - web1" in out_block


def test_redact_sensitive_dict_nested_and_sibling_fields():
    nested = {
        "token": {"value": "nested_tok_123", "id": "tok-1", "codes": ["c1", 999, True]},
        "name": "demo",
    }
    out_nested = redact_sensitive_dict(nested)
    assert out_nested["token"]["value"] == "***REDACTED***"
    assert out_nested["token"]["id"] == "tok-1"
    assert out_nested["token"]["codes"] == ["***REDACTED***", "***REDACTED***", True]
    assert out_nested["name"] == "demo"

    sibling = {"key": "APP_ENV", "value": "prod", "password": "sibling_secret_456"}
    out_sibling = redact_sensitive_dict(sibling)
    assert out_sibling["value"] == "prod"
    assert out_sibling["password"] == "***REDACTED***"

    numeric_kv = {"key": "APP_PORT", "value": 8080}
    assert redact_sensitive_dict(numeric_kv) == {"key": "APP_PORT", "value": 8080}


def test_container_labels_redact_sensitive_values():
    raw_labels = {
        "x.token": "lbl_secret_tok",
        "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$xyz$hash",
        "app.upstream": "https://user:lbl_pass@internal.local/api",
        "app.env": "production",
        "app.port": 8080,
    }
    cleaned_labels = filter_labels(raw_labels)
    assert cleaned_labels["x.token"] == "***REDACTED***"
    assert cleaned_labels["traefik.http.middlewares.auth.basicauth.users"] == "***REDACTED***"
    assert "lbl_pass" not in cleaned_labels["app.upstream"]
    assert cleaned_labels["app.env"] == "production"
    assert cleaned_labels["app.port"] == 8080

    inspect_payload = {
        "Id": "abcdef1234567890",
        "Name": "/web",
        "Config": {"Labels": dict(raw_labels), "Env": []},
    }
    inspected = clean_container_inspect(inspect_payload)
    assert inspected["Config"]["Labels"]["x.token"] == "***REDACTED***"
    compacted = compact_container_inspect(inspect_payload)
    assert compacted["Config"]["Labels"]["traefik.http.middlewares.auth.basicauth.users"] == "***REDACTED***"


def test_redact_url_credentials_preserves_credentialless_storage_and_git_schemes():
    assert redact_url_credentials("oci://ghcr.io/org/chart:1.0.0") == "oci://ghcr.io/org/chart:1.0.0"
    assert redact_url_credentials("file:///var/lib/backups/repo") == "file:///var/lib/backups/repo"
    assert redact_url_credentials("s3://my-bucket/backups/homelab") == "s3://my-bucket/backups/homelab"
    assert redact_url_credentials("git://github.com/org/repo.git") == "git://github.com/org/repo.git"
    # Still redact when credentials ARE present
    assert "mysecret" not in redact_url_credentials("s3://access:mysecret@s3.example.com/bucket")
    assert "mysecret" not in redact_url_credentials("git://user:mysecret@github.com/org/repo.git")


@pytest.mark.asyncio
async def test_centralised_redaction_sse_jobs_providers_registries_and_token_exceptions(mock_client):
    from dockhand_mcp.tools.auth_providers import test_oidc_provider
    from dockhand_mcp.tools.registries import list_registries
    from dockhand_mcp.tools.users import create_token

    ctx = MockContext(mock_client)
    with respx.mock:
        # 1. SSE output redaction
        respx.post("http://dockhand.test/api/stacks/web/deploy?env=1").mock(
            return_value=Response(
                200,
                text='data: {"output": "DB_PASSWORD=sse_leak_1"}\n\ndata: {"success": true}\n\n',
                headers={"Content-Type": "text/event-stream"},
            )
        )
        sse_res = await mock_client.post_sse("/api/stacks/web/deploy", params={"env": 1})
        assert "sse_leak_1" not in sse_res["output"]
        assert "***REDACTED***" in sse_res["output"]

        # 2. Job result redaction
        respx.post("http://dockhand.test/api/images/pull?env=1").mock(
            return_value=Response(200, json={"jobId": "j-sec-1"})
        )
        respx.get("http://dockhand.test/api/jobs/j-sec-1").mock(
            return_value=Response(
                200,
                json={"status": "done", "result": {"success": True, "output": "API_TOKEN=job_leak_2"}},
            )
        )
        job_res = await mock_client.post("/api/images/pull", params={"env": 1})
        assert "job_leak_2" not in str(job_res)

        # 3. Provider test result redaction
        respx.post("http://dockhand.test/api/auth/oidc/1/test").mock(
            return_value=Response(200, json={"success": True, "clientSecret": "oidc_leak_3"})
        )
        oidc_res = await test_oidc_provider(1, ctx=ctx)
        assert oidc_res["clientSecret"] == "***REDACTED***"

        # 4. list_registries URL credential redaction
        respx.get("http://dockhand.test/api/registries").mock(
            return_value=Response(
                200,
                json=[{"id": 1, "name": "priv", "url": "https://user:reg_pass@registry.local"}],
            )
        )
        regs = await list_registries(ctx=ctx)
        assert "reg_pass" not in regs[0]["Url"]
        assert "***REDACTED***" in regs[0]["Url"]

        # 5. Documented exception: create_token returns raw token once
        respx.post("http://dockhand.test/api/auth/tokens").mock(
            return_value=Response(200, json={"id": 1, "name": "ci", "token": "dh_raw_once_token"})
        )
        tok_res = await create_token("ci", ctx=ctx)
        assert tok_res["token"] == "dh_raw_once_token"

        # 6. _request_sse JSON and jobId results are also redacted
        respx.post("http://dockhand.test/api/stacks/web/start?env=1").mock(
            return_value=Response(200, json={"success": True, "token": "sse_json_leak"})
        )
        sse_json_res = await mock_client.post_sse("/api/stacks/web/start", params={"env": 1})
        assert sse_json_res["token"] == "***REDACTED***"

        respx.post("http://dockhand.test/api/stacks/web/stop?env=1").mock(
            return_value=Response(200, json={"jobId": "j-sse-2"})
        )
        respx.get("http://dockhand.test/api/jobs/j-sse-2").mock(
            return_value=Response(200, json={"status": "done", "result": {"success": True, "secret": "sse_job_leak"}})
        )
        sse_job_res = await mock_client.post_sse("/api/stacks/web/stop", params={"env": 1})
        assert sse_job_res["secret"] == "***REDACTED***"


@pytest.mark.asyncio
async def test_coderabbit_redaction_edge_cases(mock_client):
    import json
    from dockhand_mcp.tools.stacks import remove_stack_env_vars

    # 1. Zero-indent YAML list under secret key
    yaml_zero_indent = "password:\n- hunter2\n- second_secret\nnormal: ok\n"
    out_zero = redact_env_text(yaml_zero_indent)
    assert "hunter2" not in out_zero
    assert "second_secret" not in out_zero
    assert "normal: ok" in out_zero

    # 2. Single-line quoted secret with trailing text must not swallow next lines
    log_trailing = 'TOKEN="abc123" refresh failed\nINFO next log line ok\n'
    out_log = redact_env_text(log_trailing)
    assert "abc123" not in out_log
    assert "INFO next log line ok" in out_log

    # 3. Traefik router named 'auth' keeps its rule while basicauth.users is redacted
    labels = filter_labels({
        "traefik.http.routers.auth.rule": "Host(`auth.example.com`)",
        "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$hash",
    })
    assert labels["traefik.http.routers.auth.rule"] == "Host(`auth.example.com`)"
    assert labels["traefik.http.middlewares.auth.basicauth.users"] == "***REDACTED***"

    # 4. Metadata fields preserved, nested secret keys & lists redacted
    meta = redact_sensitive_dict({
        "credentialId": 7,
        "publicKey": "ssh-ed25519 AAAA",
        "tokenId": 42,
        "tlsKey": {"key": "raw_tls_key"},
        "tokens": [{"value": "raw_list_tok", "id": 1}],
        "kv_nested": {"key": "smtp", "value": {"password": "pw_nested"}},
        "kv_secret_nested": {"key": "SECRET_CFG", "value": {"inner": "secret_inner"}},
        "kv_auth": {"key": "Authorization", "value": "Basic dXNlcjpwYXNz"},
    })
    assert meta["credentialId"] == 7
    assert meta["publicKey"] == "ssh-ed25519 AAAA"
    assert meta["tokenId"] == 42
    assert meta["tlsKey"]["key"] == "***REDACTED***"
    assert meta["tokens"][0]["value"] == "***REDACTED***"
    assert meta["kv_nested"]["value"]["password"] == "***REDACTED***"
    assert meta["kv_auth"]["value"] == "***REDACTED***"

    direct_secret_kv = redact_sensitive_dict({"key": "SECRET_CFG", "value": {"inner": "secret_inner"}})
    assert direct_secret_kv["value"]["inner"] == "***REDACTED***"

    # 5. Token-only userinfo redacted for git/oci/s3
    assert "TOKEN" not in redact_url_credentials("git://TOKEN@github.com/org/repo.git")
    assert "TOKEN" not in redact_url_credentials("oci://TOKEN@ghcr.io/org/chart")
    assert "TOKEN" not in redact_url_credentials("s3://TOKEN@s3.example.com/bucket")

    # 6. remove_stack_env_vars does not overwrite kept secrets with ***REDACTED***
    ctx = MockContext(mock_client)
    with respx.mock:
        respx.get("http://dockhand.test/api/stacks/app/env?env=1").mock(
            return_value=Response(
                200,
                json={
                    "variables": [
                        {"key": "DROP_ME", "value": "bye", "isSecret": False},
                        {"key": "KEEP_SECRET", "value": "real_val", "isSecret": False},
                    ]
                },
            )
        )
        put_route = respx.put("http://dockhand.test/api/stacks/app/env?env=1").mock(
            return_value=Response(200, json={"success": True})
        )
        await remove_stack_env_vars("app", ["DROP_ME"], ctx=ctx, environment_id=1)
        sent = json.loads(put_route.calls.last.request.content)
        assert sent["variables"] == [{"key": "KEEP_SECRET", "value": "real_val", "isSecret": False}]

