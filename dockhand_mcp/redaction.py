"""Best-effort secret redaction for env vars, YAML/JSON/text files, URLs, and API payloads."""

import json
import re
from pathlib import Path
from typing import Any

# Unambiguous secret substrings in environment variable keys
_SECRET_KEY_SUBSTRINGS = (
    "PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN",
    "CREDENTIAL", "APIKEY", "PRIVATE_KEY", "PRIVATEKEY",
    "ACCESSKEY", "TLSKEY", "SSHKEY", "AGEKEY", "ACCOUNTKEY",
    "SIGNINGKEY", "ENCRYPTIONKEY", "CLIENTKEY", "SECRETKEY",
    "CONNECTION_STRING", "CONN_STR", "REQUIREPASS",
)

# Short/ambiguous secret words that must match as whole tokens (not substrings
# of words like MONKEY, KEYBOARD, KEYCLOAK, AUTHOR, BYPASS, COMPASS, PATH).
_SECRET_KEY_TOKENS = frozenset({
    "KEY", "AUTH", "PASS", "PWD", "PAT", "DSN", "PRIVATE",
})

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_TOKEN_SPLIT_RE = re.compile(r"[^A-Z0-9]+")

# Dict field names (lowercased) that should never be treated as secret values
_NON_SECRET_DICT_KEYS = {
    "key", "name", "id", "type", "authtype", "auth_type", "authenabled",
    "auth_enabled", "authmethod", "auth_method", "authprovider", "auth_provider",
    "tokenprefix", "token_prefix", "tokenid", "token_id", "tokenexpiresat",
    "token_expires_at", "injectedsecretkeys", "secretproviderid",
    "secret_provider_id", "credentialid", "credential_id", "publickey",
    "public_key", "passkeyid", "passkey_id", "keyid", "key_id",
    "haspassword", "hassshkey", "hastlskey", "hashawsertoken",
    "hascredentials", "iskey", "is_secret", "issecret",
}

# Patterns that indicate a sensitive dictionary field name (lowercased)
_SENSITIVE_DICT_FIELD_PATTERNS = (
    "password", "secret", "token", "privatekey", "private_key",
    "sshkey", "ssh_key", "tlskey", "tls_key", "tlsclientcert", "tls_client_cert",
    "passphrase", "apikey", "api_key", "api-key", "credential",
    "clientsecret", "client_secret", "clientkey", "client_key",
    "bindpassword", "bind_password", "webhooksecret", "webhook_secret",
    "hawsertoken", "hawser_token", "agekey", "age_key",
    "accountkey", "account_key", "accesskey", "access_key",
    "auth_config", "authconfig", "authorization",
    "qrcode", "qrdataurl", "otpauthurl", "recoverycode", "backupcode",
    "kubeconfig", "connectionstring", "connection_string", "dsn",
    "encryptionkey", "encryption_key", "signingkey", "signing_key",
)

_SENSITIVE_FILE_EXTS = (
    ".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg",
    ".properties", ".pem", ".key", ".p12", ".pfx", ".jks",
)
_SENSITIVE_FILE_NAMES = frozenset({
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    ".netrc", ".pgpass", ".my.cnf", ".npmrc", ".pypirc",
    "credentials", "kubeconfig",
})


def is_secret_key(key: str) -> bool:
    """Return True if an environment variable key matches known secret patterns."""
    if not key or not isinstance(key, str):
        return False
    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key.strip()).upper()
    if any(pattern in normalized for pattern in _SECRET_KEY_SUBSTRINGS):
        return True
    tokens = _KEY_TOKEN_SPLIT_RE.split(normalized)
    return any(tok in _SECRET_KEY_TOKENS for tok in tokens)


def is_sensitive_dict_key(key: str) -> bool:
    """Return True if a dictionary field name indicates sensitive secret material."""
    k_lower = str(key).lower()
    if k_lower in _NON_SECRET_DICT_KEYS:
        return False
    if k_lower in ("pass", "pwd") or k_lower.endswith(("_pass", "-pass", "_pwd", "-pwd")):
        return True
    if any(pat in k_lower for pat in _SENSITIVE_DICT_FIELD_PATTERNS):
        return True
    return is_secret_key(str(key))


def is_sensitive_file_path(file_path: str) -> bool:
    """Return True if a file path looks like a config, env, or key file that may hold secrets."""
    name = Path(file_path.replace("\\", "/")).name.lower()
    return (
        name.startswith(".env")
        or name in _SENSITIVE_FILE_NAMES
        or name.endswith(_SENSITIVE_FILE_EXTS)
    )


def _is_sensitive_label_key(key: str) -> bool:
    """Classify container label keys without over-redacting Traefik router/middleware names."""
    k_lower = str(key).lower()
    if "basicauth.users" in k_lower or "digestauth.users" in k_lower:
        return True
    if k_lower.startswith("traefik."):
        parts = k_lower.split(".")
        if len(parts) >= 5 and parts[2] in ("routers", "middlewares", "services"):
            setting = ".".join(parts[4:])
            return is_secret_key(setting) or is_sensitive_dict_key(setting)
    return is_secret_key(key) or is_sensitive_dict_key(key)


def filter_labels(labels: dict | None) -> dict | None:
    """Strip verbose Docker Compose/Build labels and redact sensitive label values."""
    if not labels:
        return labels
    prefixes_to_strip = ("org.opencontainers.", "com.docker.", "net.nr-ops.", "com.docker.compose.")
    cleaned: dict[str, Any] = {}
    for k, v in labels.items():
        if k.startswith(prefixes_to_strip):
            continue
        if _is_sensitive_label_key(k):
            cleaned[k] = "***REDACTED***" if v not in (None, "", "***", "***REDACTED***") else v
        elif isinstance(v, str):
            cleaned[k] = _redact_inline_secrets(v)
        else:
            cleaned[k] = v
    return cleaned


def redact_env_secrets(env_list: list | None) -> list | None:
    """
    Redact values of environment variables whose keys match secret patterns
    or whose values contain URLs with embedded credentials.
    """
    if not env_list or not isinstance(env_list, list):
        return env_list

    redacted = []
    for entry in env_list:
        if not isinstance(entry, str) or "=" not in entry:
            redacted.append(entry)
            continue
        key, _, val = entry.partition("=")
        if is_secret_key(key):
            redacted.append(f"{key}=***REDACTED***")
        elif "://" in val:
            redacted.append(f"{key}={redact_url_credentials(val)}")
        else:
            redacted.append(entry)
    return redacted


_ENV_LINE_RE = re.compile(
    r"^(\s*(?:-\s*)?(?:export\s+)?)([\"']?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$"
)
_YAML_KV_LINE_RE = re.compile(
    r"^(\s*(?:-\s+)?)([\"']?)([A-Za-z_][A-Za-z0-9_.-]*)\2(\s*:\s*)(\S.*)$"
)
_YAML_EMPTY_KEY_RE = re.compile(
    r"^(\s*(?:-\s+)?)([\"']?)([A-Za-z_][A-Za-z0-9_.-]*)\2(\s*:\s*)$"
)
_YAML_FLOW_KV_RE = re.compile(
    r"([\"']?)([A-Za-z_][A-Za-z0-9_.-]*)\1([ \t]*:[ \t]*)(?:\"(?:\\.|[^\"\\])*\"|'(?:''|[^'])*'|[^\s,}\]\"'][^,}\]]*)"
)
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_INLINE_URL_RE = re.compile(r"(?:rest:)?[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+")
_INLINE_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(Authorization(?:\s+header)?[ \t]*:[ \t]*(?:(?:Bearer|Basic|Token|ApiKey)[ \t]+)?)([^\s\"',;]+)"
)
_INLINE_BEARER_RE = re.compile(r"(?i)\b(Bearer)([ \t]+)([^\s\"',;]+)")
_SECRET_CLI_FLAGS = frozenset({
    "--password", "--passwd", "--passphrase", "--requirepass",
    "--secret", "--token", "--api-key", "--api_key", "--apikey",
    "--access-token", "--auth-token", "--client-secret", "--private-key",
    "--db-password", "--redis-password", "--smtp-password", "--webhook-secret",
})
_INLINE_CLI_FLAG_RE = re.compile(
    r"(?i)(--(?:password|passwd|passphrase|requirepass|secret|token|"
    r"api-key|api_key|apikey|access-token|auth-token|client-secret|"
    r"private-key|db-password|redis-password|smtp-password|webhook-secret))"
    r"(=|[ \t]+)(\"(?:\\.|[^\"\\])*\"|'(?:''|[^'])*'|[^\s)\]}]+)"
)
_INLINE_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]*)=("
    r"\"(?:\\.|[^\"\\])*\"|'(?:''|[^'])*'|[^\s)\]}]+)"
)


def _redact_inline_urls(text: str) -> str:
    """Redact credentials inside any URLs embedded in a line of text."""
    if "://" not in text:
        return text
    return _INLINE_URL_RE.sub(lambda m: redact_url_credentials(m.group(0)), text)


def _redact_inline_secrets(text: str) -> str:
    """Redact mid-line KEY=VAL secrets, Bearer/Authorization tokens, CLI secret flags, and URLs."""
    result = _redact_inline_urls(text)
    result = _INLINE_AUTH_HEADER_RE.sub(r"\1***REDACTED***", result)
    result = _INLINE_BEARER_RE.sub(r"\1\2***REDACTED***", result)

    def _replace_cli_flag(match: re.Match[str]) -> str:
        flag, sep, val = match.group(1), match.group(2), match.group(3)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            return f"{flag}{sep}{val[0]}***REDACTED***{val[0]}"
        return f"{flag}{sep}***REDACTED***"

    result = _INLINE_CLI_FLAG_RE.sub(_replace_cli_flag, result)

    if "=" in result:
        def _replace_kv(match: re.Match[str]) -> str:
            key, val = match.group(1), match.group(2)
            if not is_secret_key(key):
                return match.group(0)
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                return f"{key}={val[0]}***REDACTED***{val[0]}"
            return f"{key}=***REDACTED***"

        result = _INLINE_KV_RE.sub(_replace_kv, result)

    return result


def _redact_cmd_args(items: list[Any]) -> list[Any]:
    """Redact secret values passed via CLI flags in command/entrypoint arrays."""
    out: list[Any] = []
    redact_next = False
    for item in items:
        if redact_next and isinstance(item, str):
            out.append("***REDACTED***")
            redact_next = False
            continue
        redact_next = False
        if isinstance(item, str):
            item_lower = item.lower()
            if item_lower in _SECRET_CLI_FLAGS:
                out.append(item)
                redact_next = True
                continue
            eq_idx = item.find("=")
            if eq_idx != -1 and item_lower[:eq_idx] in _SECRET_CLI_FLAGS:
                out.append(f"{item[:eq_idx + 1]}***REDACTED***")
                continue
            out.append(_redact_inline_secrets(item))
        else:
            out.append(redact_sensitive_dict(item))
    return out


def _redact_flow_mappings(body: str) -> str:
    """Redact secret key/value pairs inside inline YAML flow mappings ({...})."""
    def _replace_kv(match: re.Match[str]) -> str:
        quote_ch, key, sep = match.group(1), match.group(2), match.group(3)
        if is_secret_key(key):
            return f"{quote_ch}{key}{quote_ch}{sep}***REDACTED***"
        return match.group(0)

    return re.sub(
        r"\{[^{}]*\}",
        lambda m: _YAML_FLOW_KV_RE.sub(_replace_kv, m.group(0)),
        body,
    )


def redact_env_text(raw_text: str | None) -> str | None:
    """
    Redact values of secret keys in raw .env content, Docker Compose YAML, or logs.

    Preserves comments, blank lines, indentation, and non-secret values while
    replacing secret values, PEM private keys, and URL credentials with '***REDACTED***'.
    """
    if not raw_text or not isinstance(raw_text, str):
        return raw_text

    out_lines: list[str] = []
    block_secret_indent: int | None = None
    multiline_env_quote: str | None = None
    in_pem_key = False

    for line in raw_text.splitlines(keepends=True):
        ending = ""
        body = line
        if body.endswith("\r\n"):
            ending = "\r\n"
            body = body[:-2]
        elif body.endswith("\n"):
            ending = "\n"
            body = body[:-1]

        if in_pem_key:
            m_end = _PEM_END_RE.search(body)
            if m_end:
                in_pem_key = False
                out_lines.append(f"{m_end.group(0)}{ending}")
            else:
                out_lines.append(f"***REDACTED***{ending}")
            continue

        if multiline_env_quote is not None:
            if body.rstrip().endswith(multiline_env_quote) and not body.rstrip().endswith(f"\\{multiline_env_quote}"):
                out_lines.append(f"***REDACTED***{multiline_env_quote}{ending}")
                multiline_env_quote = None
            else:
                out_lines.append(f"***REDACTED***{ending}")
            continue

        m_begin = _PEM_BEGIN_RE.search(body)
        if m_begin:
            m_end = _PEM_END_RE.search(body)
            if m_end:
                out_lines.append(f"{m_begin.group(0)} ***REDACTED*** {m_end.group(0)}{ending}")
            else:
                in_pem_key = True
                out_lines.append(f"{m_begin.group(0)}{ending}")
            continue

        stripped = body.lstrip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue

        line_indent = len(body) - len(stripped)
        if block_secret_indent is not None:
            if line_indent > block_secret_indent or (
                line_indent == block_secret_indent and stripped.startswith("- ")
            ):
                if stripped.startswith("- "):
                    out_lines.append(f"{' ' * line_indent}- ***REDACTED***{ending}")
                else:
                    out_lines.append(f"{' ' * line_indent}***REDACTED***{ending}")
                continue
            block_secret_indent = None

        m_env = _ENV_LINE_RE.match(body)
        if m_env:
            prefix, open_q, key, sep, val = m_env.groups()
            if is_secret_key(key):
                val_stripped = val.strip()
                if (
                    len(val_stripped) >= 1
                    and val_stripped[0] in ('"', "'")
                    and re.search(rf"(?<!\\){re.escape(val_stripped[0])}", val_stripped[1:]) is None
                ):
                    multiline_env_quote = val_stripped[0]
                    out_lines.append(f"{prefix}{open_q}{key}{sep}{multiline_env_quote}***REDACTED***{ending}")
                    continue
                close_q = open_q if open_q and val.endswith(open_q) else ""
                out_lines.append(f"{prefix}{open_q}{key}{sep}***REDACTED***{close_q}{ending}")
                continue
            if "://" in val:
                out_lines.append(f"{prefix}{open_q}{key}{sep}{_redact_inline_urls(val)}{ending}")
                continue

        m_yaml = _YAML_KV_LINE_RE.match(body)
        if m_yaml:
            indent, quote_ch, key, sep, val = m_yaml.groups()
            if is_secret_key(key):
                if _YAML_BLOCK_SCALAR_RE.match(val.strip()):
                    block_secret_indent = len(indent)
                    out_lines.append(line)
                    continue
                if val.startswith("[") and val.endswith("]"):
                    out_lines.append(f"{indent}{quote_ch}{key}{quote_ch}{sep}[***REDACTED***]{ending}")
                    continue
                if not val.startswith(("{", "[")):
                    out_lines.append(f"{indent}{quote_ch}{key}{quote_ch}{sep}***REDACTED***{ending}")
                    continue
            elif "://" in val and not val.startswith(("{", "[")):
                out_lines.append(f"{indent}{quote_ch}{key}{quote_ch}{sep}{_redact_inline_urls(val)}{ending}")
                continue

        m_yaml_empty = _YAML_EMPTY_KEY_RE.match(body)
        if m_yaml_empty:
            indent, _, key, _ = m_yaml_empty.groups()
            if is_secret_key(key):
                block_secret_indent = len(indent)
                out_lines.append(line)
                continue

        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                parsed_json = json.loads(stripped)
            except (ValueError, TypeError):
                parsed_json = None
            if isinstance(parsed_json, (dict, list)):
                redacted_json = json.dumps(redact_sensitive_dict(parsed_json), separators=(",", ":"))
                out_lines.append(f"{' ' * line_indent}{redacted_json}{ending}")
                continue

        if "{" in body and "}" in body:
            redacted_flow = _redact_flow_mappings(body)
            if redacted_flow != body:
                out_lines.append(f"{_redact_inline_secrets(redacted_flow)}{ending}")
                continue

        redacted_body = _redact_inline_secrets(body)
        if redacted_body != body:
            out_lines.append(f"{redacted_body}{ending}")
            continue

        out_lines.append(line)

    return "".join(out_lines)


def redact_file_content(text: str, file_path: str = "") -> str:
    """Redact secrets from file text, parsing JSON payloads structurally when possible."""
    lower_path = file_path.lower()
    stripped = text.lstrip()
    is_json_like = lower_path.endswith(".json") or stripped.startswith(("{", "["))
    if is_json_like:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                return json.dumps(redact_sensitive_dict(parsed), indent=2)
        except (ValueError, TypeError):
            pass

        def _replace_partial_json_kv(match: re.Match[str]) -> str:
            quote_ch, key, sep = match.group(1), match.group(2), match.group(3)
            if is_secret_key(key) or is_sensitive_dict_key(key):
                return f'{quote_ch}{key}{quote_ch}{sep}"***REDACTED***"'
            return match.group(0)

        sanitized = _YAML_FLOW_KV_RE.sub(_replace_partial_json_kv, text)
        return redact_env_text(sanitized) or sanitized
    return redact_env_text(text) or text


_WEBHOOK_PATH_RE = re.compile(
    r"(https?://[^/\s]+/(?:api/webhooks/\d+|services/[^/\s]+/[^/\s]+)/)([^\s/?#]+)",
    re.IGNORECASE,
)
_TELEGRAM_BOT_RE = re.compile(
    r"(https?://api\.telegram\.org/bot)([^/\s?#]+)",
    re.IGNORECASE,
)
_URL_SECRET_QUERY_RE = re.compile(
    r"([?&](?:token|api_?key|secret|auth|access_?token|password|pwd|key|sig|signature)=)([^&#\s]+)",
    re.IGNORECASE,
)


def redact_url_credentials(url: str) -> str:
    """Redact credentials or tokens embedded in a URL, restic URI, or Apprise URI."""
    if not isinstance(url, str) or "://" not in url:
        return url

    prefix = ""
    working = url
    if working.lower().startswith("rest:") and "://" in working[5:]:
        prefix = working[:5]
        working = working[5:]

    scheme, _, after_scheme = working.partition("://")
    delim_positions = [pos for ch in ("/", "?", "#") if (pos := after_scheme.find(ch)) != -1]
    split_at = min(delim_positions) if delim_positions else len(after_scheme)
    authority = after_scheme[:split_at]
    tail = after_scheme[split_at:]

    if "@" in authority:
        userinfo, host = authority.rsplit("@", 1)
        if ":" in userinfo:
            user, _, _ = userinfo.partition(":")
            authority = f"{user}:***REDACTED***@{host}"
        elif scheme.lower() in ("http", "https", "ws", "wss", "git", "oci", "s3"):
            authority = f"***REDACTED***@{host}"
        working = f"{scheme}://{authority}{tail}"

    working = _WEBHOOK_PATH_RE.sub(r"\1***REDACTED***", working)
    working = _TELEGRAM_BOT_RE.sub(r"\1***REDACTED***", working)
    working = _URL_SECRET_QUERY_RE.sub(r"\1***REDACTED***", working)

    scheme, _, rest = working.partition("://")
    if scheme.lower() not in (
        "http", "https", "ws", "wss", "tcp", "unix", "ssh", "sftp",
        "oci", "file", "s3", "git",
        "postgres", "postgresql", "mysql", "redis", "rediss", "mongodb", "mongodb+srv", "amqp", "amqps",
    ) and rest:
        return f"{prefix}{scheme}://***REDACTED***"

    return f"{prefix}{working}"


def _redact_secret_subtree(value: Any) -> Any:
    """Redact all leaf string/numeric values inside a nested dict/list under a sensitive key."""
    if isinstance(value, dict):
        has_sibling_value = "value" in value
        out: dict[str, Any] = {}
        for k, v in value.items():
            k_lower = str(k).lower()
            is_meta_scalar = (
                not isinstance(v, (dict, list))
                and k_lower in _NON_SECRET_DICT_KEYS
                and (k_lower != "key" or has_sibling_value)
            )
            if is_meta_scalar:
                out[k] = v
            else:
                out[k] = _redact_secret_subtree(v)
        return out
    if isinstance(value, list):
        return [_redact_secret_subtree(item) for item in value]
    if isinstance(value, str):
        return "***REDACTED***" if value not in ("", "***", "***REDACTED***", "********") else value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "***REDACTED***"
    return value


def redact_sensitive_dict(data: Any) -> Any:
    """
    Recursively redact sensitive fields in dicts/lists returned by Dockhand APIs.
    """
    if isinstance(data, list):
        return _redact_cmd_args(data)

    if not isinstance(data, dict):
        return data

    is_kv_entry = "key" in data and "value" in data and isinstance(data.get("key"), str)

    result: dict[str, Any] = {}
    for k, v in data.items():
        if is_kv_entry and k == "value":
            entry_is_secret = (
                data.get("isSecret") is True
                or is_secret_key(data["key"])
                or is_sensitive_dict_key(data["key"])
            )
            if entry_is_secret:
                if isinstance(v, (dict, list)):
                    result[k] = _redact_secret_subtree(v)
                else:
                    result[k] = "***REDACTED***" if v not in (None, "", "***", "***REDACTED***") else v
            elif isinstance(v, (dict, list)):
                result[k] = redact_sensitive_dict(v)
            elif isinstance(v, str):
                result[k] = _redact_inline_secrets(v)
            else:
                result[k] = v
            continue

        k_lower = str(k).lower()

        if isinstance(v, list):
            if k_lower in ("urls", "webhook_urls", "webhookurls"):
                result[k] = [redact_url_credentials(u) if isinstance(u, str) else redact_sensitive_dict(u) for u in v]
            elif is_sensitive_dict_key(k):
                result[k] = [
                    "***REDACTED***" if isinstance(item, str) and item not in ("", "***", "***REDACTED***", "********")
                    else _redact_secret_subtree(item)
                    for item in v
                ]
            else:
                result[k] = _redact_cmd_args(v)
            continue

        if isinstance(v, dict):
            if is_sensitive_dict_key(k):
                result[k] = _redact_secret_subtree(v)
            else:
                result[k] = redact_sensitive_dict(v)
            continue

        if isinstance(v, str):
            if is_sensitive_dict_key(k) and v not in ("", "***", "***REDACTED***", "********"):
                result[k] = "***REDACTED***"
                continue
            result[k] = _redact_inline_secrets(v)
            continue

        if isinstance(v, (int, float)) and not isinstance(v, bool) and is_sensitive_dict_key(k):
            result[k] = "***REDACTED***"
            continue

        result[k] = v

    return result
