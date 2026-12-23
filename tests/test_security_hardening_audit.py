"""
Comprehensive unit tests for Hydrogen security audit remediations (H1-H3, M1-M4, L1-L4).
"""

import httpx
import pytest
import respx
from httpx import Response

from dockhand_mcp.client import DockhandAPIError, DockhandClient
from dockhand_mcp.tools import get_tool_annotations
from dockhand_mcp.utils import (
    extract_streamed_text,
    is_sensitive_dict_key,
    is_sensitive_file_path,
    parse_since_to_epoch,
    redact_env_secrets,
    redact_env_text,
    redact_file_content,
    redact_sensitive_dict,
    redact_url_credentials,
    safe_glob_match,
    validate_http_url,
    validate_positive_int,
    validate_repo_url,
)


class MockContext:
    def __init__(self, client: DockhandClient):
        class _ReqCtx:
            def __init__(self, c: DockhandClient):
                self.lifespan_context = {"dockhand": c}

        self.request_context = _ReqCtx(client)


@pytest.fixture
async def mock_client():
    client = DockhandClient("http://dockhand.test", api_token="tok-audit")
    yield client
    await client.close()


@pytest.fixture
def mock_ctx(mock_client):
    return MockContext(mock_client)


def test_utils_redaction_and_validation_hardening():
    # M3: control characters & SSH/SCP argument-injection hostnames
    with pytest.raises(ValueError, match="control characters"):
        validate_repo_url("https://github.com/org/repo.git\r\nX-Injected: 1")
    with pytest.raises(ValueError, match="Invalid SSH repository"):
        validate_repo_url("ssh://-oProxyCommand=id/repo.git")
    with pytest.raises(ValueError, match="Invalid SSH repository"):
        validate_repo_url("ssh://-user@github.com/org/repo.git")
    with pytest.raises(ValueError, match="Invalid repository URL"):
        validate_repo_url("git@-oProxyCommand=id:org/repo.git")
    with pytest.raises(ValueError, match="control characters"):
        validate_http_url("https://registry.local\n")

    # M1 & L2: validate_positive_int & parse_since_to_epoch(bool)
    assert validate_positive_int(5, "limit", max_value=10) == 5
    with pytest.raises(ValueError, match="<= 10"):
        validate_positive_int(11, "limit", max_value=10)
    with pytest.raises(ValueError, match="positive integer"):
        validate_positive_int(True, "limit")
    with pytest.raises(ValueError, match="got bool"):
        parse_since_to_epoch(True)

    # L4: safe_glob_match with ?, *, backtracking, and pathological multi-wildcard patterns
    assert safe_glob_match("web-1", "web-?") is True
    assert safe_glob_match("abcxyzdef", "a*x*f") is True
    assert safe_glob_match("aaaaaaaaaaaaaaaaaaaaaaaaaaaaab", "a*a*a*a*a*a*c") is False

    # H2: is_sensitive_dict_key & is_sensitive_file_path
    assert is_sensitive_dict_key("db_pass") is True
    assert is_sensitive_dict_key("pwd") is True
    assert is_sensitive_dict_key("Authorization") is True
    assert is_sensitive_dict_key("X-Api-Key") is True
    assert is_sensitive_dict_key("qrDataUrl") is True
    assert is_sensitive_dict_key("kubeconfig") is True
    assert is_sensitive_dict_key("hasPassword") is False
    assert is_sensitive_file_path(".env.production") is True
    assert is_sensitive_file_path("/root/.ssh/id_rsa") is True
    assert is_sensitive_file_path("/etc/ssl/server.key") is True
    assert is_sensitive_file_path("/app/README.md") is False

    # H2: redact_url_credentials (empty-user, restic rest:, Telegram bot, query secrets)
    assert redact_url_credentials("https://:ghp_secret123@github.com/org/repo.git") == (
        "https://:***REDACTED***@github.com/org/repo.git"
    )
    assert redact_url_credentials("rest:https://user:s3cr3t@backup.local/repo") == (
        "rest:https://user:***REDACTED***@backup.local/repo"
    )
    assert redact_url_credentials("https://api.telegram.org/bot123456:ABC-DEF/sendMessage") == (
        "https://api.telegram.org/bot***REDACTED***/sendMessage"
    )
    assert redact_url_credentials("https://hook.local/run?token=abc123&api_key=xyz789&ok=1") == (
        "https://hook.local/run?token=***REDACTED***&api_key=***REDACTED***&ok=1"
    )

    # H2: redact_env_secrets with connection strings & _PAT suffix (not _PATH!)
    redacted_env = redact_env_secrets([
        "DATABASE_URL=postgres://admin:superpass@db:5432/app",
        "GITHUB_PAT=ghp_super_secret",
        "DATA_PATH=/var/lib/data",
        "CONFIG_PATH=/etc/app",
        "APP_ENV=prod",
    ])
    assert redacted_env == [
        "DATABASE_URL=postgres://admin:***REDACTED***@db:5432/app",
        "GITHUB_PAT=***REDACTED***",
        "DATA_PATH=/var/lib/data",
        "CONFIG_PATH=/etc/app",
        "APP_ENV=prod",
    ]

    # H2: redact_env_text (PEM private key, multi-line quoted .env, YAML list/hyphen/URL, inline log URL)
    raw = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
        "SECRET_LINE_2\n"
        "-----END PRIVATE KEY-----\n"
        'TLS_KEY="-----BEGIN PRIVATE KEY-----\\nINLINE_SECRET_KEY\\n-----END PRIVATE KEY-----"\n'
        'SSH_PRIVATE_KEY="line1\n'
        "line2_secret\n"
        'line3_end"\n'
        "DATABASE_URL=postgres://u:p@db/app\n"
        "services:\n"
        "  - password: list_secret\n"
        "  api-key: hyphen_secret\n"
        "  db.password: dotted_secret\n"
        "  dsn_url: redis://:redispass@cache:6379/0\n"
        "  database_url: postgres://yamluser:yamlpass@db:5432/app\n"
        "connected to https://admin:logpass@host.local/api\n"
    )
    cleaned = redact_env_text(raw)
    for leaked in (
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        "SECRET_LINE_2",
        "INLINE_SECRET_KEY",
        "line1",
        "line2_secret",
        "line3_end",
        ":p@db",
        "list_secret",
        "hyphen_secret",
        "dotted_secret",
        "redispass",
        "yamlpass",
        "logpass",
    ):
        assert leaked not in cleaned

    # H2: extract_streamed_text (all JSON & fallback paths)
    assert extract_streamed_text(b'"hello"', {"content-type": "application/json"}, False) == "hello"
    obj_json = extract_streamed_text(
        b'{"apiKey": "secret123", "ok": true}', {"content-type": "application/json"}, False
    )
    assert "secret123" not in obj_json and "***REDACTED***" in obj_json
    assert extract_streamed_text(b"{not-json", {"content-type": "application/json"}, False) == "{not-json"
    trunc_json = extract_streamed_text(
        b'{"content": "API_KEY=secret\\nLINE2=ok', {"content-type": "application/json"}, True
    )
    assert "API_KEY=secret\nLINE2=ok" == trunc_json
    assert extract_streamed_text(b'{"other": "abc', {"content-type": "application/json"}, True) == '{"other": "abc'

    # H2: redact_file_content (nested JSON, truncated/partial JSON, & invalid JSON fallback)
    nested = '{"nested": {"a": 1}, "secret": "top_leak", "recoveryCodes": ["c1", "c2"]}'
    redacted_json = redact_file_content(nested, "/app/config.json")
    assert "top_leak" not in redacted_json and "c1" not in redacted_json and "***REDACTED***" in redacted_json
    partial_json = '{"password":"partial_json_secret","name":"safe","padding":"XXXX'
    redacted_partial = redact_file_content(partial_json, "/app/large.json")
    assert "partial_json_secret" not in redacted_partial and "***REDACTED***" in redacted_partial and '"name":"safe"' in redacted_partial
    bad_json = redact_file_content("API_TOKEN=bad_json_secret", "/app/broken.json")
    assert "bad_json_secret" not in bad_json and "***REDACTED***" in bad_json

    # H2: redact_sensitive_dict ({key, value} URL & secret lists)
    d = redact_sensitive_dict({
        "env": [{"key": "DATABASE_URL", "value": "postgres://u:secret@host/db"}],
        "recoveryCodes": ["code1", "code2"],
    })
    assert "secret" not in d["env"][0]["value"]
    assert d["recoveryCodes"] == ["***REDACTED***", "***REDACTED***"]


@pytest.mark.asyncio
async def test_client_bool_validation_and_request_error_wrapping(mock_client):
    # L2: bool & non-positive IDs rejected
    with pytest.raises(ValueError, match="positive integer"):
        await mock_client.resolve_environment_id(True)
    with pytest.raises(ValueError, match="positive integer"):
        await mock_client.resolve_environment_id(0)
    with pytest.raises(ValueError, match="Invalid Git stack identifier"):
        await mock_client.resolve_git_stack_id(True)
    with pytest.raises(ValueError, match="positive integer"):
        await mock_client.resolve_git_stack_id(0)

    # L3: httpx.RequestError wrapped cleanly across _request_raw, _request_sse, download_bytes
    with respx.mock:
        respx.get("http://dockhand.test/api/err-raw").mock(
            side_effect=httpx.ConnectError("dial failed https://user:pw@dockhand.test")
        )
        respx.post("http://dockhand.test/api/err-sse").mock(
            side_effect=httpx.ReadTimeout("timeout https://user:pw@dockhand.test")
        )
        respx.get("http://dockhand.test/api/err-dl").mock(
            side_effect=httpx.ConnectError("stream failed https://user:pw@dockhand.test")
        )

        with pytest.raises(DockhandAPIError) as e1:
            await mock_client.get("/api/err-raw")
        assert e1.value.status_code == 503 and "pw" not in e1.value.detail

        with pytest.raises(DockhandAPIError) as e2:
            await mock_client.post_sse("/api/err-sse")
        assert e2.value.status_code == 503 and "pw" not in e2.value.detail

        with pytest.raises(DockhandAPIError) as e3:
            await mock_client.download_bytes("/api/err-dl")
        assert e3.value.status_code == 503 and "pw" not in e3.value.detail


@pytest.mark.asyncio
async def test_tool_hardening_containers_envs_stacks_git_audit_security(mock_ctx, tmp_path, monkeypatch):
    from dockhand_mcp.tools.audit import get_audit_log
    from dockhand_mcp.tools.containers import get_container_file_content, get_container_logs
    from dockhand_mcp.tools.environments import list_environments
    from dockhand_mcp.tools.git_stacks import review_git_stack
    from dockhand_mcp.tools.registries import create_registry, update_registry
    from dockhand_mcp.tools.security import _resolve_export_target, _sanitize_export_filename
    from dockhand_mcp.tools.stacks import get_stack_deploy_log

    # M2: newly added destructive annotations
    for tool_name in (
        "update_stack_compose",
        "update_stack_env",
        "deploy_stack",
        "deploy_git_stack",
        "sync_and_deploy_git_stack",
        "create_container_path",
        "relocate_stack",
        "run_schedule",
        "run_backup_config",
        "init_backup_destination",
        "deploy_git_repository",
        "export_vulnerabilities",
    ):
        assert get_tool_annotations(tool_name).destructiveHint is True

    # M1: audit offset validation
    with pytest.raises(ValueError, match="non-negative integer"):
        await get_audit_log(ctx=mock_ctx, offset=-1)

    # M3: registry URL validation
    with pytest.raises(ValueError, match="Invalid registry URL"):
        await create_registry(1, "bad", "custom", "file:///etc/passwd", ctx=mock_ctx)
    with pytest.raises(ValueError, match="Invalid registry URL"):
        await update_registry(1, 2, ctx=mock_ctx, url="ftp://bad.host")

    # M4: Windows reserved export filenames & relative DOCKHAND_EXPORT_DIR rejection (before mkdir/download)
    from dockhand_mcp.tools.security import export_vulnerabilities

    for reserved in ("CON", "nul.csv", "COM1.json", "LPT9"):
        with pytest.raises(ValueError, match="non-reserved"):
            _sanitize_export_filename(reserved, None, "csv")
    assert _sanitize_export_filename(None, 'attachment; filename="CON.csv"', "csv") == "vulnerabilities-export.csv"
    with pytest.raises(ValueError, match="absolute directory path"):
        _resolve_export_target("relative/exports", "out.csv")
    monkeypatch.setenv("DOCKHAND_EXPORT_DIR", "relative/exports")
    with pytest.raises(ValueError, match="absolute directory path"):
        await export_vulnerabilities(1, ctx=mock_ctx, save_to_file=True)

    with respx.mock:
        # H1: get_container_file_content redacts .env & enforces max_bytes
        respx.get("http://dockhand.test/api/containers/c1/files/content?env=1&path=%2Fapp%2F.env").mock(
            return_value=Response(200, text="DB_PASSWORD=container_secret\nAPP=ok\n")
        )
        content = await get_container_file_content(1, "c1", "/app/.env", ctx=mock_ctx)
        assert "container_secret" not in content and "***REDACTED***" in content
        with pytest.raises(ValueError, match="positive integer"):
            await get_container_file_content(1, "c1", "/app/.env", ctx=mock_ctx, max_bytes=0)

        # M1: get_container_logs byte cap truncation
        respx.get("http://dockhand.test/api/containers/c1/logs?env=1&tail=100").mock(
            return_value=Response(200, text="A" * 150_000)
        )
        logs = await get_container_logs(1, "c1", ctx=mock_ctx)
        assert "TRUNCATED AT 131072 BYTES" in logs

        # H3: list_environments dict wrapper strips hawserToken / tlsKey
        respx.get("http://dockhand.test/api/environments").mock(
            return_value=Response(
                200,
                json={"environments": [{"id": 1, "name": "local", "hawserToken": "ht_leak", "tlsKey": "tk_leak"}]},
            )
        )
        envs = await list_environments(ctx=mock_ctx)
        assert "hawserToken" not in envs["environments"][0]
        assert "tlsKey" not in envs["environments"][0]

        # H3: get_stack_deploy_log redacts secrets in dict & bare string
        respx.get("http://dockhand.test/api/stacks/app/deploys/1/log?env=1").mock(
            return_value=Response(200, json={"log": "API_TOKEN=deploy_secret\nstatus=ok"})
        )
        dlog = await get_stack_deploy_log("app", 1, ctx=mock_ctx, environment_id=1)
        assert "deploy_secret" not in dlog["log"] and "***REDACTED***" in dlog["log"]

        respx.get("http://dockhand.test/api/stacks/app/deploys/2/log?env=1").mock(
            return_value=Response(200, text="DB_PASSWORD=raw_deploy_secret\nline2")
        )
        slog = await get_stack_deploy_log("app", 2, ctx=mock_ctx, environment_id=1)
        assert "raw_deploy_secret" not in slog and "***REDACTED***" in slog

        # H3: review_git_stack hostFiles redaction & truncation when include_content=True
        respx.get("http://dockhand.test/api/git/stacks/10/review").mock(
            return_value=Response(
                200,
                json={
                    "files": [],
                    "hostFiles": [
                        {"path": ".env", "content": "SECRET_KEY=host_leak\n" + ("X" * 200)},
                        "PASSWORD=str_host_leak",
                        123,
                    ],
                },
            )
        )
        rev = await review_git_stack(10, ctx=mock_ctx, include_content=True, max_file_bytes=64)
        assert "host_leak" not in rev["hostFiles"][0]["content"]
        assert rev["hostFiles"][0]["contentTruncated"] is True
        assert "str_host_leak" not in rev["hostFiles"][1]
        assert rev["hostFiles"][2] == 123
