"""
Utility functions for the Dockhand MCP server.

Re-exports validation, redaction, and formatting helpers for backward compatibility.
"""

from .formatting import (
    clean_container_inspect,
    compact_container_inspect,
    extract_streamed_text,
    paginate_items,
    redact_and_truncate,
    strip_nulls,
    truncate_id,
    truncate_utf8_bytes,
)
from .redaction import (
    _is_sensitive_label_key,
    _redact_cmd_args,
    _redact_flow_mappings,
    _redact_inline_secrets,
    _redact_inline_urls,
    _redact_secret_subtree,
    filter_labels,
    is_secret_key,
    is_sensitive_dict_key,
    is_sensitive_file_path,
    redact_env_secrets,
    redact_env_text,
    redact_file_content,
    redact_sensitive_dict,
    redact_url_credentials,
)
from .validation import (
    encode_path,
    get_client,
    parse_memory_bytes,
    parse_since_to_epoch,
    safe_glob_match,
    validate_http_url,
    validate_non_negative_int,
    validate_positive_int,
    validate_repo_url,
)

__all__ = [
    "_is_sensitive_label_key",
    "_redact_cmd_args",
    "_redact_flow_mappings",
    "_redact_inline_secrets",
    "_redact_inline_urls",
    "_redact_secret_subtree",
    "clean_container_inspect",
    "compact_container_inspect",
    "encode_path",
    "extract_streamed_text",
    "filter_labels",
    "get_client",
    "is_secret_key",
    "is_sensitive_dict_key",
    "is_sensitive_file_path",
    "paginate_items",
    "parse_memory_bytes",
    "parse_since_to_epoch",
    "redact_and_truncate",
    "redact_env_secrets",
    "redact_env_text",
    "redact_file_content",
    "redact_sensitive_dict",
    "redact_url_credentials",
    "safe_glob_match",
    "strip_nulls",
    "truncate_id",
    "truncate_utf8_bytes",
    "validate_http_url",
    "validate_non_negative_int",
    "validate_positive_int",
    "validate_repo_url",
]
