"""
Dockhand API client with session-based cookie authentication.

Handles:
- Login via POST /api/auth/login with cookie jar
- Proactive session refresh (23h window, Dockhand sessions last 24h)
- Concurrent login guard via asyncio.Lock
- Transparent 401 retry
- Generic get/post/put/delete with JSON parsing
"""

import asyncio
import json
import logging
import os
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from .utils import encode_path, redact_env_text, redact_sensitive_dict, redact_url_credentials

logger = logging.getLogger(__name__)


class DockhandAuthError(Exception):
    """Raised when authentication with Dockhand fails."""


class DockhandAPIError(Exception):
    """Raised when a Dockhand API call returns a non-2xx status."""

    JOB_POLL_DEADLINE_SECONDS = 300.0
    JOB_POLL_INITIAL_INTERVAL = 0.25
    JOB_POLL_MAX_INTERVAL = 2.0

    def __init__(self, status_code: int, detail: str, method: str = "", path: str = ""):
        self.status_code = status_code
        self.detail = detail
        self.method = method
        self.path = path
        super().__init__(f"HTTP {status_code} on {method} {path}: {detail}")


class DockhandAuth:
    """
    Manages Dockhand session lifecycle.

    - Supports static Bearer API tokens (DOCKHAND_API_TOKEN) or session cookies.
    - Uses httpx's built-in cookie jar (not manual Set-Cookie parsing).
    - Tracks a 23-hour expiry window for proactive session refresh.
    - Uses asyncio.Lock to prevent concurrent login storms.
    """

    SESSION_TIMEOUT = timedelta(hours=23)

    JOB_POLL_DEADLINE_SECONDS = 300.0
    JOB_POLL_INITIAL_INTERVAL = 0.25
    JOB_POLL_MAX_INTERVAL = 2.0

    def __init__(self, base_url: str, username: str = "", password: str = "", api_token: str = ""):
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._api_token = api_token
        self._login_lock = asyncio.Lock()
        self._session_expires_at: datetime | None = None
        self.session_version = 0

    @property
    def uses_token(self) -> bool:
        """Return True when using Bearer API token authentication."""
        return bool(self._api_token)

    def _is_valid(self) -> bool:
        """Check if the current session is still within the expiry window."""
        if self.uses_token:
            return True
        if self._session_expires_at is None:
            return False
        return datetime.now(UTC) < self._session_expires_at

    async def ensure_authenticated(self, client: httpx.AsyncClient) -> None:
        """Re-authenticate if expired or not yet logged in."""
        if self._is_valid():
            return

        async with self._login_lock:
            if self._is_valid():
                return
            await self._login(client)

    async def invalidate_and_retry(self, client: httpx.AsyncClient, failed_version: int) -> None:
        """
        Called when a request receives a 401. Invalidates the current session
        and forces a re-login, but ONLY if the session hasn't already been
        refreshed by another concurrent request.
        """
        if self.uses_token:
            return
        async with self._login_lock:
            if self.session_version == failed_version:
                self._session_expires_at = None
                client.cookies.clear()
                await self._login(client)

    async def _login(self, client: httpx.AsyncClient) -> None:
        """
        Perform the actual login request.

        Uses the SAME httpx.AsyncClient as the main client so that:
        - TLS settings (verify, cert) are shared
        - Timeouts are shared
        - Cookies are stored in the client's cookie jar automatically
        """
        login_url = f"{self._base_url}/api/auth/login"
        payload = {
            "username": self._username,
            "password": self._password,
            "provider": "local",
        }

        logger.info("Authenticating with Dockhand as %s", self._username)

        try:
            resp = await client.post(login_url, json=payload)
        except httpx.RequestError as exc:
            raise DockhandAuthError(
                f"Failed to connect to Dockhand at {redact_url_credentials(self._base_url)}: {exc}"
            ) from exc

        if resp.status_code != 200:
            raw_detail = resp.text[:300] if resp.text else resp.reason_phrase
            detail = redact_env_text(raw_detail) or raw_detail
            raise DockhandAuthError(
                f"Dockhand login failed (HTTP {resp.status_code}): {detail}"
            )

        # httpx automatically stores Set-Cookie headers in client.cookies.
        # Verify that at least one cookie was set.
        if not client.cookies:
            raw_body = resp.text[:200]
            safe_body = redact_env_text(raw_body) or raw_body
            raise DockhandAuthError(
                "Dockhand login succeeded but no session cookies were returned. "
                f"Response: {safe_body}"
            )

        self._session_expires_at = datetime.now(UTC) + self.SESSION_TIMEOUT
        self.session_version += 1
        logger.info("Authenticated with Dockhand (session valid for ~23h)")


class DockhandClient:
    """
    Async HTTP client for the Dockhand REST API.

    Wraps httpx.AsyncClient with:
    - Session-based cookie auth (managed by DockhandAuth)
    - Transparent 401 retry with re-login
    - Generic get/post/put/delete returning parsed JSON
    - Proper async lifecycle (close / context manager)
    """

    JOB_POLL_DEADLINE_SECONDS = 300.0
    JOB_POLL_INITIAL_INTERVAL = 0.25
    JOB_POLL_MAX_INTERVAL = 2.0

    def __init__(
        self,
        base_url: str,
        username: str = "",
        password: str = "",
        verify_ssl: bool = True,
        api_token: str = "",
        read_only: bool = False,
        timeout: float = 30.0,
    ):
        self._base_url = base_url.rstrip("/")
        self._read_only = read_only
        self._auth = DockhandAuth(self._base_url, username, password, api_token=api_token)
        default_headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers=default_headers,
            timeout=httpx.Timeout(timeout, connect=min(10.0, timeout)),
            follow_redirects=False,
            verify=verify_ssl,
        )
        self._cached_default_env: int | None = None
        self._env_resolve_lock = asyncio.Lock()

    def _check_read_only(self, method: str, path: str) -> None:
        """Raise DockhandAPIError(403) if mutating HTTP method is called in read-only mode."""
        if self._read_only and method.upper() not in ("GET", "HEAD", "OPTIONS"):
            raise DockhandAPIError(
                403,
                "Operation blocked: server is running in DOCKHAND_READ_ONLY mode",
                method.upper(),
                path,
            )

    async def close(self) -> None:
        """Close the underlying httpx client and release connections."""
        await self._client.aclose()

    async def __aenter__(self) -> "DockhandClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()


    async def resolve_environment_id(self, environment_id: int | None = None) -> int:
        """
        Resolve the target environment ID.

        If environment_id is provided, returns it directly.
        Otherwise:
        1. Checks DOCKHAND_DEFAULT_ENV environment variable.
        2. Checks cached default environment ID.
        3. Queries GET /api/environments. If exactly one environment exists, caches and returns its ID.
        4. If multiple environments exist, raises ValueError listing available environment IDs.
        """
        if environment_id is not None:
            if isinstance(environment_id, bool) or not isinstance(environment_id, int) or environment_id < 1:
                raise ValueError(f"Invalid environment_id {environment_id!r}: must be a positive integer.")
            return environment_id

        env_var = os.environ.get("DOCKHAND_DEFAULT_ENV", "").strip()
        if env_var:
            try:
                parsed_env = int(env_var)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid DOCKHAND_DEFAULT_ENV '{env_var}': must be a positive integer environment ID."
                ) from exc
            if parsed_env < 1:
                raise ValueError(f"Invalid DOCKHAND_DEFAULT_ENV '{env_var}': must be a positive integer (>= 1).")
            return parsed_env

        if self._cached_default_env is not None:
            return self._cached_default_env

        async with self._env_resolve_lock:
            if self._cached_default_env is not None:
                return self._cached_default_env

            try:
                data = await self.get("/api/environments")
            except Exception as exc:
                raise ValueError(f"Could not automatically resolve default environment: {exc}. Please specify environment_id.") from exc

            envs = data.get("environments", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            if not envs:
                raise ValueError("No environments found in Dockhand. Please check your Dockhand instance configuration.")

            for e in envs:
                if e.get("isDefault") or e.get("default") or e.get("is_default"):
                    def_id = e.get("id") or e.get("Id")
                    if def_id is not None:
                        self._cached_default_env = int(def_id)
                        return self._cached_default_env

            if len(envs) == 1:
                env_id = envs[0].get("id") or envs[0].get("Id")
                if env_id is not None:
                    self._cached_default_env = int(env_id)
                    return self._cached_default_env

            env_list_str = ", ".join(f"[{e.get('id')}: '{e.get('name')}']" for e in envs)
            raise ValueError(
                f"Multiple Dockhand environments found ({env_list_str}). "
                "Please specify 'environment_id' or set the DOCKHAND_DEFAULT_ENV environment variable."
            )

    async def resolve_git_stack_id(self, stack: int | str) -> int:
        """
        Resolve a Git stack identifier (numeric ID or human-readable stackName).

        If an integer (or numeric string) is passed, returns int(stack).
        Otherwise queries GET /api/git/stacks and matches stackName/name.
        """
        if isinstance(stack, bool):
            raise ValueError(f"Invalid Git stack identifier {stack!r}: expected positive integer or stack name.")
        if isinstance(stack, int):
            if stack < 1:
                raise ValueError(f"Invalid Git stack identifier {stack!r}: must be a positive integer.")
            return stack

        s_str = str(stack).strip()
        if s_str.isdigit():
            return int(s_str)

        try:
            stacks = await self.get("/api/git/stacks")
        except Exception as exc:
            raise ValueError(f"Could not resolve Git stack '{stack}': {exc}") from exc

        if isinstance(stacks, list):
            s_lower = s_str.lower()
            for item in stacks:
                if not isinstance(item, dict):
                    continue
                name = item.get("stackName") or item.get("name") or item.get("Name")
                if name and str(name).lower() == s_lower:
                    return int(item["id"])

            available = [str(item.get("stackName") or item.get("name")) for item in stacks if isinstance(item, dict) and (item.get("stackName") or item.get("name"))]
            raise ValueError(
                f"Git stack '{stack}' not found. Available Git stacks: {', '.join(available) if available else 'none'}"
            )

        raise ValueError(f"Could not resolve Git stack '{stack}': unexpected API response from /api/git/stacks")

    # ── Generic HTTP methods ─────────────────────────────────────────────

    async def get(
        self, path: str, params: dict[str, Any] | None = None, *, redact: bool = True
    ) -> Any:
        """Authenticated GET returning parsed JSON."""
        return await self._request("GET", path, params=params, redact=redact)

    async def post(
        self,
        path: str,
        json: Any = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
    ) -> Any:
        """Authenticated POST returning parsed JSON."""
        return await self._request("POST", path, json_body=json, params=params, data=data, files=files)

    async def put(
        self,
        path: str,
        json: Any = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """Authenticated PUT returning parsed JSON."""
        return await self._request("PUT", path, json_body=json, params=params)

    async def delete(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        json: Any = None,
    ) -> Any:
        """Authenticated DELETE returning parsed JSON. Some Dockhand DELETE
        endpoints accept a request body."""
        return await self._request("DELETE", path, json_body=json, params=params)

    async def download_bytes(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        max_bytes: int = 32768,
        on_chunk: Any | None = None,
    ) -> tuple[bytes, bool, dict[str, str]]:
        """Stream an authenticated GET response up to max_bytes.

        When on_chunk is provided, streams chunks directly to on_chunk(chunk) without
        buffering the full payload in memory. Returns (data, truncated, headers_lower).
        """
        self._check_read_only("GET", path)
        await self._auth.ensure_authenticated(self._client)

        clean_params = (
            {k: v for k, v in params.items() if v is not None} if params else None
        )
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(120.0, connect=10.0)}
        if clean_params:
            kwargs["params"] = clean_params

        current_version = self._auth.session_version
        retried = False
        while True:
            need_reauth = False
            try:
                async with self._client.stream("GET", path, **kwargs) as resp:
                    if resp.status_code == 401 and not self._auth.uses_token and not retried:
                        need_reauth = True
                        retried = True
                    else:
                        self._raise_for_redirect(resp, "GET", path)
                        if resp.status_code >= 400:
                            err_buf = bytearray()
                            async for chunk in resp.aiter_bytes():
                                err_buf.extend(chunk)
                                if len(err_buf) >= 1024:
                                    break
                            raw_detail = err_buf[:1024].decode("utf-8", errors="replace")[:300] or resp.reason_phrase
                            detail = redact_env_text(raw_detail) or raw_detail
                            raise DockhandAPIError(resp.status_code, detail, "GET", path)
                        env_error = resp.headers.get("x-dockhand-env-error", "").strip()
                        if env_error:
                            raise DockhandAPIError(503, f"Environment error: {env_error}", "GET", path)

                        buf = bytearray()
                        total_bytes = 0
                        truncated = False
                        async for chunk in resp.aiter_bytes():
                            if on_chunk is not None:
                                if total_bytes + len(chunk) > max_bytes:
                                    truncated = True
                                    break
                                on_chunk(chunk)
                                total_bytes += len(chunk)
                            else:
                                buf.extend(chunk)
                                if len(buf) > max_bytes:
                                    truncated = True
                                    break
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        if (
                            on_chunk is None
                            and not truncated
                            and "application/json" in headers.get("content-type", "").lower()
                        ):
                            try:
                                parsed_dl = json.loads(bytes(buf).decode("utf-8", errors="replace"))
                            except (ValueError, TypeError):
                                parsed_dl = None
                            job_id = self._extract_job_id(parsed_dl)
                            if job_id is not None:
                                job_res = await self._poll_job(job_id, "GET", path, is_read=True)
                                encoded = json.dumps(job_res).encode("utf-8")
                                return encoded[:max_bytes], len(encoded) > max_bytes, headers
                        return bytes(buf[:max_bytes]), truncated, headers
            except httpx.RequestError as exc:
                raise DockhandAPIError(
                    503,
                    f"Request failed: {redact_env_text(str(exc)) or str(exc)}",
                    "GET",
                    path,
                ) from exc
            if need_reauth:
                await self._auth.invalidate_and_retry(self._client, current_version)

    # ── Server-Sent Events (SSE) helpers ─────────────────────────────────

    async def post_sse(
        self, path: str, json: Any = None, params: dict[str, Any] | None = None
    ) -> Any:
        """POST returning Server-Sent Events. Parses the events and returns combined output."""
        return await self._request_sse("POST", path, json_body=json, params=params)

    async def put_sse(
        self, path: str, json: Any = None, params: dict[str, Any] | None = None
    ) -> Any:
        """PUT returning Server-Sent Events. Parses the events and returns combined output."""
        return await self._request_sse("PUT", path, json_body=json, params=params)

    async def _request_sse(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Make a request expecting an SSE stream and parse the data lines."""
        self._check_read_only(method, path)
        await self._auth.ensure_authenticated(self._client)

        clean_params = {k: v for k, v in params.items() if v is not None} if params else None
        
        headers = {"Accept": "text/event-stream"}
        kwargs: dict[str, Any] = {"headers": headers}
        if json_body is not None:
            kwargs["json"] = json_body
        if clean_params:
            kwargs["params"] = clean_params

        current_version = self._auth.session_version
        
        # Dockhand deploy streams can take a long time, use a longer timeout (5 mins)
        kwargs["timeout"] = httpx.Timeout(300.0, connect=10.0)
        try:
            resp = await self._client.request(method, path, **kwargs)

            if resp.status_code == 401 and not self._auth.uses_token:
                await self._auth.invalidate_and_retry(self._client, current_version)
                resp = await self._client.request(method, path, **kwargs)
        except httpx.RequestError as exc:
            raise DockhandAPIError(
                503,
                f"Request failed: {redact_env_text(str(exc)) or str(exc)}",
                method,
                path,
            ) from exc

        self._raise_for_redirect(resp, method, path)
        if resp.status_code >= 400:
            raw_detail = resp.text[:300] if resp.text else resp.reason_phrase
            detail = redact_env_text(raw_detail) or raw_detail
            raise DockhandAPIError(resp.status_code, detail, method, path)

        env_error = resp.headers.get("x-dockhand-env-error", "").strip()
        if env_error:
            raise DockhandAPIError(503, f"Environment error: {env_error}", method, path)

        parsed = self._parse_sse_response(resp, method=method, path=path)
        job_id = self._extract_job_id(parsed)
        if job_id is not None:
            polled = await self._poll_job(job_id, method, path, is_read=False)
            return self._redact_api_result(method, path, polled)
        return self._redact_api_result(method, path, parsed)

    @staticmethod
    def _parse_json_or_raise(resp: httpx.Response, method: str, path: str) -> Any:
        try:
            return resp.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raw_snippet = resp.text[:200] if resp.text else ""
            safe_snippet = redact_env_text(raw_snippet) or raw_snippet
            raise DockhandAPIError(
                resp.status_code,
                f"Malformed JSON response: {safe_snippet}",
                method,
                path,
            ) from exc

    @staticmethod
    def _extract_job_id(data: Any) -> str | None:
        if (
            isinstance(data, dict)
            and set(data.keys()) == {"jobId"}
            and isinstance(data["jobId"], str)
            and data["jobId"].strip()
        ):
            return data["jobId"].strip()
        return None

    @staticmethod
    def _normalize_job_outcome(
        job: dict[str, Any],
        method: str,
        path: str,
        *,
        is_read: bool,
    ) -> Any:
        status = str(job.get("status", "")).lower()
        result = job.get("result")
        lines = job.get("lines") if isinstance(job.get("lines"), list) else []

        if is_read:
            if status in ("error", "failed"):
                err_msg = (
                    result.get("error")
                    if isinstance(result, dict) and result.get("error")
                    else job.get("error") or "Background job failed"
                )
                safe_err = redact_env_text(str(err_msg)) or str(err_msg)
                raise DockhandAPIError(500, safe_err, method, path)
            if isinstance(result, dict) and set(result.keys()) == {"error"} and result["error"]:
                safe_err = redact_env_text(str(result["error"])) or str(result["error"])
                raise DockhandAPIError(500, safe_err, method, path)
            return result

        had_failure = status in ("error", "failed")
        output_parts: list[str] = []
        if job.get("error"):
            had_failure = True
            output_parts.append(str(job["error"]))

        for entry in (lines or []):
            if not isinstance(entry, dict):
                continue
            ev = str(entry.get("event", "")).lower()
            data = entry.get("data")
            if ev == "error":
                had_failure = True
            if isinstance(data, dict):
                for key in ("output", "line", "message"):
                    if data.get(key) is not None:
                        output_parts.append(str(data[key]))
                if data.get("error"):
                    output_parts.append(str(data["error"]))
                    had_failure = True
                if "success" in data and not bool(data["success"]):
                    had_failure = True
                if str(data.get("type", "")).lower() == "error" or str(data.get("status", "")).lower() == "error":
                    had_failure = True
                if data.get("cancelled") is True:
                    had_failure = True
                summary = data.get("summary")
                if isinstance(summary, dict) and summary.get("failed"):
                    had_failure = True

        if isinstance(result, dict):
            if "success" in result and not bool(result["success"]):
                had_failure = True
            if result.get("error"):
                had_failure = True
            if str(result.get("status", "")).lower() == "error" or str(result.get("type", "")).lower() == "error":
                had_failure = True
            if result.get("cancelled") is True:
                had_failure = True
            summary = result.get("summary")
            if isinstance(summary, dict) and summary.get("failed"):
                had_failure = True
            out = dict(result)
            out["success"] = not had_failure
            if output_parts and "output" not in out:
                out["output"] = "\n".join(output_parts)
            return out

        return {
            "success": not had_failure,
            "result": result,
            "output": "\n".join(output_parts),
        }

    async def _poll_job(
        self,
        job_id: str,
        method: str,
        path: str,
        *,
        is_read: bool,
    ) -> Any:
        job_path = f"/api/jobs/{encode_path(job_id)}"
        deadline = time.monotonic() + self.JOB_POLL_DEADLINE_SECONDS
        interval = self.JOB_POLL_INITIAL_INTERVAL

        while True:
            resp = await self._request_raw("GET", job_path)
            job = self._parse_json_or_raise(resp, "GET", job_path)
            if not isinstance(job, dict):
                raise DockhandAPIError(502, "Unexpected non-object job payload", "GET", job_path)
            status = str(job.get("status", "")).lower()
            if status in ("done", "completed", "complete", "error", "failed"):
                return self._normalize_job_outcome(job, method, path, is_read=is_read)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"success": False, "pending": True, "jobId": job_id}
            await asyncio.sleep(min(interval, remaining))
            interval = min(interval * 2.0, self.JOB_POLL_MAX_INTERVAL)

    @staticmethod
    def _raise_for_redirect(resp: httpx.Response, method: str, path: str) -> None:
        if 300 <= resp.status_code < 400:
            location = resp.headers.get("location", "")
            if location:
                if location.startswith("//"):
                    safe_loc = redact_url_credentials(f"https:{location}")[len("https:"):]
                elif "://" in location:
                    safe_loc = redact_url_credentials(location)
                else:
                    prefixed = f"https://placeholder.invalid{location if location.startswith('/') else '/' + location}"
                    safe_loc = redact_url_credentials(prefixed)[len("https://placeholder.invalid"):]
                loc_info = f" -> {safe_loc}"
            else:
                loc_info = ""
            raise DockhandAPIError(
                resp.status_code,
                f"Unexpected redirect ({resp.status_code}){loc_info}; redirects are not followed",
                method,
                path,
            )

    @staticmethod
    def _parse_sse_response(
        resp: httpx.Response,
        method: str = "",
        path: str = "",
    ) -> dict[str, Any]:
        content_type = resp.headers.get("content-type", "").lower()
        if "application/json" in content_type:
            return DockhandClient._parse_json_or_raise(resp, method, path)
        if "text/html" in content_type:
            return {"success": False, "output": resp.text[:500]}

        text = resp.text
        lines = text.splitlines()
        combined_output: list[str] = []
        current_event = ""
        event_data_lines: list[str] = []
        saw_terminal = False
        had_failure = False

        terminal_ok_statuses = {
            "success",
            "warning",
            "skipped",
            "completed",
            "complete",
            "done",
            "deployed",
        }

        def _process_payload(payload: str, event_name: str) -> None:
            nonlocal saw_terminal, had_failure
            try:
                data = json.loads(payload)
            except json.JSONDecodeError:
                combined_output.append(payload)
                return

            if not isinstance(data, dict):
                combined_output.append(str(data))
                return

            if "output" in data:
                combined_output.append(str(data["output"]))
            if data.get("error"):
                combined_output.append(str(data["error"]))
                had_failure = True

            if "success" in data:
                saw_terminal = True
                if not bool(data["success"]):
                    had_failure = True

            event_type = str(data.get("type", "")).lower()
            status_val = str(data.get("status", "")).lower()

            if event_name == "error" or event_type == "error" or status_val == "error":
                had_failure = True

            if event_name == "result":
                saw_terminal = True
                if data.get("cancelled") is True:
                    had_failure = True
            elif (
                event_type == "complete"
                or status_val in terminal_ok_statuses
                or "result" in data
                or ("updatesFound" in data and "results" in data)
                or ("scanned" in data and "total" in data)
            ):
                saw_terminal = True
                summary = data.get("summary")
                if isinstance(summary, dict) and summary.get("failed"):
                    had_failure = True

        def _flush_event() -> None:
            nonlocal current_event, event_data_lines
            if event_data_lines:
                _process_payload("\n".join(event_data_lines), current_event)
                event_data_lines = []
            current_event = ""

        for line in lines:
            trimmed = line.strip()
            if not trimmed:
                _flush_event()
                continue
            if trimmed.startswith("event:"):
                current_event = trimmed[6:].strip().lower()
                if current_event == "error":
                    had_failure = True
                continue
            if trimmed.startswith("data:"):
                event_data_lines.append(trimmed[5:].lstrip())

        _flush_event()

        success = saw_terminal and not had_failure
        output = "\n".join(combined_output) if combined_output else text
        output = redact_env_text(output) or ""
        return {
            "success": success,
            "output": output,
        }

    async def health_check(self) -> dict[str, Any]:
        """Check Dockhand server health. Returns parsed JSON or a status dict."""
        resp = await self._request_raw("GET", "/api/health")
        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            return self._parse_json_or_raise(resp, "GET", "/api/health")
        return {"status": resp.text.strip() or "ok", "statusCode": resp.status_code}

    # ── Internal request plumbing ────────────────────────────────────────

    # Documented one-time plaintext token creation endpoints that intentionally return raw tokens
    _RAW_TOKEN_CREATION_ENDPOINTS = frozenset(
        {
            ("POST", "/api/auth/tokens"),
            ("POST", "/api/hawser/tokens"),
        }
    )

    @classmethod
    def _redact_api_result(cls, method: str, path: str, data: Any) -> Any:
        """Apply centralized response redaction except on documented one-time token creation endpoints."""
        if (method.upper(), path) in cls._RAW_TOKEN_CREATION_ENDPOINTS:
            return data
        if isinstance(data, (dict, list)):
            return redact_sensitive_dict(data)
        return data

    async def _request(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        *,
        redact: bool = True,
    ) -> Any:
        """
        Make an authenticated request, parse JSON, and handle errors.
        Retries once on 401 after re-login, and transparently polls background jobs.
        """
        resp = await self._request_raw(method, path, json_body=json_body, params=params, data=data, files=files)
        parsed = self._parse_response(resp, method=method, path=path)
        job_id = self._extract_job_id(parsed)
        if job_id is not None:
            polled = await self._poll_job(
                job_id,
                method,
                path,
                is_read=(method.upper() in ("GET", "HEAD", "OPTIONS")),
            )
            return self._redact_api_result(method, path, polled) if redact else polled
        return self._redact_api_result(method, path, parsed) if redact else parsed

    async def _request_raw(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """
        Make an authenticated request with transparent 401 retry.
        Returns the raw httpx.Response (caller is responsible for parsing).
        """
        self._check_read_only(method, path)
        # Ensure we have a valid session before the first attempt.
        await self._auth.ensure_authenticated(self._client)

        # Filter out None values from params.
        clean_params = (
            {k: v for k, v in params.items() if v is not None} if params else None
        )

        kwargs: dict[str, Any] = {}
        if json_body is not None:
            kwargs["json"] = json_body
        if data is not None:
            kwargs["data"] = data
        if files is not None:
            kwargs["files"] = files
        if clean_params:
            kwargs["params"] = clean_params

        # Capture current session version before making the request
        current_version = self._auth.session_version

        try:
            resp = await self._client.request(method, path, **kwargs)

            # Transparent 401 retry - re-login and try once more.
            if resp.status_code == 401 and not self._auth.uses_token:
                logger.info("Received 401 on %s %s, re-authenticating...", method, path)
                await self._auth.invalidate_and_retry(self._client, current_version)
                resp = await self._client.request(method, path, **kwargs)
        except httpx.RequestError as exc:
            raise DockhandAPIError(
                503,
                f"Request failed: {redact_env_text(str(exc)) or str(exc)}",
                method,
                path,
            ) from exc

        # Raise on non-2xx (after any retry).
        self._raise_for_redirect(resp, method, path)
        if resp.status_code >= 400:
            raw_detail = resp.text[:300] if resp.text else resp.reason_phrase
            detail = redact_env_text(raw_detail) or raw_detail
            raise DockhandAPIError(resp.status_code, detail, method, path)

        content_type = resp.headers.get("content-type", "").lower()
        if "text/html" in content_type:
            raise DockhandAPIError(
                resp.status_code,
                "Unexpected HTML response (expected JSON or plain text); check DOCKHAND_URL or proxy/auth configuration",
                method,
                path,
            )

        # Dockhand v1.0.61+ returns HTTP 200 [] with X-Dockhand-Env-Error: unreachable
        # when an environment's Docker daemon cannot be reached.
        env_error = resp.headers.get("x-dockhand-env-error", "").strip()
        if env_error:
            raise DockhandAPIError(503, f"Environment error: {env_error}", method, path)

        return resp

    @staticmethod
    def _parse_response(resp: httpx.Response, method: str = "", path: str = "") -> Any:
        """Parse response body as JSON, falling back to plain text."""
        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            return DockhandClient._parse_json_or_raise(resp, method, path)
        text = resp.text.strip()
        if text:
            return text
        return None
