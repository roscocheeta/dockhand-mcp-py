"""
Real loopback ASGI fake Dockhand server for E2E testing (Starlette + Uvicorn).

Exercises real TCP sockets, real httpx cookie jars, real chunked SSE streaming,
HTTP 204/302/401/500 responses, and optional self-signed HTTPS without needing
Docker or a live Dockhand instance.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "dockhand"


def load_golden_endpoints() -> dict[str, Any]:
    return json.loads((FIXTURES_DIR / "endpoints.json").read_text(encoding="utf-8"))["endpoints"]


def load_golden_sse() -> str:
    return (FIXTURES_DIR / "deploy_stream.sse").read_text(encoding="utf-8")


def generate_self_signed_cert(tmp_dir: Path) -> tuple[Path, Path]:
    """Generate an ephemeral self-signed localhost cert/key using cryptography."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = tmp_dir / "localhost.crt"
    key_path = tmp_dir / "localhost.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class FakeDockhandServer:
    """In-process loopback HTTP/HTTPS server running Uvicorn on a background thread."""

    def __init__(
        self,
        *,
        valid_username: str = "testuser",
        valid_password: str = "testpass",
        valid_token: str = "dh_e2e_token_123",
        use_tls: bool = False,
    ) -> None:
        self.valid_username = valid_username
        self.valid_password = valid_password
        self.valid_token = valid_token
        self.use_tls = use_tls

        self.endpoints = load_golden_endpoints()
        self.sse_payload = load_golden_sse()

        self.active_cookie_value = "sid_v1"
        self.login_count = 0
        self.env_requests = 0
        self.expire_next_cookie = False
        self.omit_cookie_on_next_login = False
        self.recorded_requests: list[dict[str, Any]] = []

        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        scheme = "https" if self.use_tls else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    def _is_authorized(self, request: Request) -> bool:
        auth = request.headers.get("authorization", "")
        if auth == f"Bearer {self.valid_token}":
            return True
        if self.expire_next_cookie:
            self.expire_next_cookie = False
            return False
        return request.cookies.get("connect.sid") == self.active_cookie_value

    async def _manifest_fallback(self, request: Request) -> Response:
        """Manifest-backed fallback handler validating unknown routes against upstream_manifest.json."""
        if not self._is_authorized(request):
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        from tests.test_upstream_contract import ManifestRouter, load_manifest

        if not hasattr(self, "_manifest_router"):
            self._manifest_router = ManifestRouter(load_manifest())
        body = await request.body()
        import httpx as _httpx

        req = _httpx.Request(
            request.method,
            str(request.url),
            headers=dict(request.headers),
            content=body,
        )
        resp = self._manifest_router.handle_request(req)
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
        )

    def _build_app(self) -> Starlette:
        async def login(request: Request) -> Response:
            body = await request.json()
            if body.get("username") != self.valid_username or body.get("password") != self.valid_password:
                return JSONResponse({"error": "Invalid credentials"}, status_code=401)
            self.login_count += 1
            resp = JSONResponse({"user": {"username": self.valid_username}})
            if self.omit_cookie_on_next_login:
                self.omit_cookie_on_next_login = False
                return resp
            self.active_cookie_value = f"sid_v{self.login_count}"
            resp.set_cookie("connect.sid", self.active_cookie_value, path="/", httponly=True)
            return resp

        async def health(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse(self.endpoints["health"]["response"])

        async def environments(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            self.env_requests += 1
            await asyncio.sleep(0.02)
            return JSONResponse(self.endpoints["environments"]["response"])

        async def containers(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if request.query_params.get("env") == "99":
                return JSONResponse([], headers={"X-Dockhand-Env-Error": "unreachable"})
            return JSONResponse(self.endpoints["containers"]["response"])

        async def container_logs(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            cid = request.path_params["cid"]
            if cid == "empty-204":
                return Response(status_code=204)
            return JSONResponse(self.endpoints["container_logs"]["response"])

        async def container_file_content(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if request.query_params.get("path") == "/empty":
                return Response(status_code=204)
            return PlainTextResponse("hello café\n")

        async def container_start(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return Response(status_code=204)

        async def stacks(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse(self.endpoints["stacks"]["response"])

        async def stack_deploy(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)

            async def _gen():
                for chunk in self.sse_payload.split("\n\n"):
                    if chunk.strip():
                        yield (chunk + "\r\n\r\n").encode("utf-8")
                        await asyncio.sleep(0.01)

            return StreamingResponse(_gen(), media_type="text/event-stream")

        async def git_stacks(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse(self.endpoints["git_stacks"]["response"])

        async def vuln_count(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if request.query_params.get("groupBy") == "container":
                return JSONResponse(self.endpoints["vulnerabilities_count_grouped"]["response"])
            return JSONResponse(self.endpoints["vulnerabilities_count"]["response"])

        async def prune_build_cache(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse(self.endpoints["prune_build_cache_job"]["response"])

        async def env_build_cache_prune(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if request.method == "GET":
                return JSONResponse(self.endpoints["build_cache_prune_settings"]["response"])
            if request.method == "POST":
                body = await request.json()
                return JSONResponse({"success": True, "settings": body})
            return JSONResponse({"success": True})

        async def redirect_endpoint(request: Request) -> Response:
            return RedirectResponse(url="/api/health", status_code=302)

        async def changelog(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return Response(status_code=204)

        async def backup_destinations(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({
                "destinations": [
                    {
                        "id": 1,
                        "name": "s3-homelab",
                        "repository": "s3:https://s3.local/backups",
                        "password": "leaked_repo_password",
                        "sshPrivateKey": "-----BEGIN OPENSSH PRIVATE KEY-----",
                        "tlsClientCert": "-----BEGIN CERTIFICATE-----",
                        "envVars": {
                            "AWS_SECRET_ACCESS_KEY": "leaked_s3_secret",
                            "B2_ACCOUNT_KEY": "leaked_b2_key",
                            "AWS_REGION": "ap-southeast-2",
                        },
                        "testStatus": "ok",
                    }
                ]
            })

        async def backup_destination_get(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({
                "id": int(request.path_params["id"]),
                "name": "s3-homelab",
                "repository": "s3:https://s3.local/backups",
                "password": "leaked_repo_password",
                "sshPrivateKey": "-----BEGIN OPENSSH PRIVATE KEY-----",
                "tlsClientCert": "-----BEGIN CERTIFICATE-----",
                "envVars": {
                    "AWS_SECRET_ACCESS_KEY": "leaked_s3_secret",
                    "B2_ACCOUNT_KEY": "leaked_b2_key",
                    "AWS_REGION": "ap-southeast-2",
                },
            })

        async def backup_snapshot_dump(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)

            async def _stream_big_env():
                yield b"DB_PASSWORD=top_secret_backup_pw\nAPP_MODE=prod\n"
                for _ in range(50):
                    yield b"FILLER_LINE=0123456789abcdef\n" * 100

            return StreamingResponse(_stream_big_env(), media_type="text/plain")

        async def backup_sse_job(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)

            async def _gen():
                yield b'data: {"output": "starting backup job"}\r\n\r\n'
                await asyncio.sleep(0.01)
                yield b'data: {"output": "backup job done", "success": true}\r\n\r\n'

            return StreamingResponse(_gen(), media_type="text/event-stream")

        async def vuln_export(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            csv_body = b"CVE,Severity,Package\nCVE-2026-9999,critical,openssl\n"
            return Response(
                content=csv_body,
                media_type="text/csv",
                headers={"Content-Disposition": 'attachment; filename="vulns-e2e.csv"'},
            )

        async def git_stack_review(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({
                "state": "changes",
                "branch": "main",
                "files": [
                    {
                        "path": "compose.yml",
                        "status": "modified",
                        "oldContent": 'environment: {DB_PASSWORD: leaked_old_flow, APP_MODE: dev}\n',
                        "newContent": 'environment: {DB_PASSWORD: leaked_new_flow, APP_MODE: prod}\n',
                    }
                ],
            })

        async def volume_browse_content(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({"content": "SECRET_KEY=leaked_vol_secret\nAPP_PORT=8080\n" + ("X" * 500)})

        async def schedule_execution_get(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({
                "id": 7,
                "status": "failed",
                "logs": "2026-12-23T00:00:00Z ERROR auth failed API_TOKEN=leaked_exec_tok\n" + ("Y" * 500),
            })

        async def system_disk(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({"imagesSize": 1024000, "containersSize": 204800})

        async def self_update_check(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({"updateAvailable": False, "currentVersion": "1.0.62"})

        async def get_job_status(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            jid = request.path_params["jid"]
            return JSONResponse({
                "id": jid,
                "status": "done",
                "lines": [{"event": "result", "data": {"success": True}}],
                "result": {"success": True, "reclaimed": 1024},
            })

        async def user_mfa(request: Request) -> Response:
            if not self._is_authorized(request):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            return JSONResponse({
                "enabled": True,
                "secret": "JBSWY3DPEHPK3PXP_LEAK",
                "otpauthUrl": "otpauth://totp/dockhand?secret=LEAK",
                "qrCode": "data:image/png;base64,LEAK",
                "qrDataUrl": "data:image/png;base64,LEAK_DATAURL",
                "recoveryCodes": ["rec-1", "rec-2"],
                "backupCodes": ["bk-1", "bk-2"],
            })

        app = Starlette(
            routes=[
                Route("/api/auth/login", login, methods=["POST"]),
                Route("/api/health", health, methods=["GET"]),
                Route("/api/environments", environments, methods=["GET"]),
                Route("/api/environments/{id:int}/build-cache-prune", env_build_cache_prune, methods=["GET", "POST", "PUT"]),
                Route("/api/containers", containers, methods=["GET"]),
                Route("/api/containers/{cid}/logs", container_logs, methods=["GET"]),
                Route("/api/containers/{cid}/files/content", container_file_content, methods=["GET"]),
                Route("/api/containers/{cid}/start", container_start, methods=["POST"]),
                Route("/api/containers/batch-update-stream", backup_sse_job, methods=["POST"]),
                Route("/api/stacks", stacks, methods=["GET"]),
                Route("/api/stacks/{name}/deploy", stack_deploy, methods=["POST"]),
                Route("/api/git/stacks", git_stacks, methods=["GET"]),
                Route("/api/git/stacks/{id:int}/review", git_stack_review, methods=["GET"]),
                Route("/api/vulnerabilities/count", vuln_count, methods=["GET"]),
                Route("/api/vulnerabilities/export", vuln_export, methods=["GET"]),
                Route("/api/prune/build-cache", prune_build_cache, methods=["POST"]),
                Route("/api/backup/destinations", backup_destinations, methods=["GET"]),
                Route("/api/backup/destinations/{id:int}", backup_destination_get, methods=["GET"]),
                Route("/api/backup/snapshots/{id}/dump", backup_snapshot_dump, methods=["GET"]),
                Route("/api/backup/configs/{id:int}/run", backup_sse_job, methods=["POST"]),
                Route("/api/backup/restore", backup_sse_job, methods=["POST"]),
                Route("/api/volumes/{name}/browse/content", volume_browse_content, methods=["GET"]),
                Route("/api/schedules/executions/{id:int}", schedule_execution_get, methods=["GET"]),
                Route("/api/system/disk", system_disk, methods=["GET"]),
                Route("/api/self-update/check", self_update_check, methods=["GET"]),
                Route("/api/users/{id:int}/mfa", user_mfa, methods=["POST"]),
                Route("/api/jobs/{jid}", get_job_status, methods=["GET"]),
                Route("/api/redirect-test", redirect_endpoint, methods=["GET"]),
                Route("/api/changelog", changelog, methods=["GET"]),
                Route("/api/{rest:path}", self._manifest_fallback, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
            ]
        )

        recorder = self.recorded_requests

        class _RecordMiddleware(BaseHTTPMiddleware):
            async def dispatch(self, request: Request, call_next: Any) -> Response:
                body_bytes = await request.body()
                recorder.append(
                    {
                        "method": request.method,
                        "path": request.url.path,
                        "query": str(request.url.query),
                        "headers": dict(request.headers),
                        "body": body_bytes.decode("utf-8", errors="replace"),
                    }
                )
                return await call_next(request)

        app.add_middleware(_RecordMiddleware)
        return app

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()

        ssl_kwargs: dict[str, Any] = {}
        if self.use_tls:
            self._tmp_dir = tempfile.TemporaryDirectory()
            cert_path, key_path = generate_self_signed_cert(Path(self._tmp_dir.name))
            ssl_kwargs["ssl_certfile"] = str(cert_path)
            ssl_kwargs["ssl_keyfile"] = str(key_path)

        config = uvicorn.Config(
            self._build_app(),
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
            **ssl_kwargs,
        )
        self._server = uvicorn.Server(config)

        def _run() -> None:
            asyncio.run(self._server.serve())  # type: ignore[union-attr]

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()

        # Wait until server reports started
        deadline = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5)
        while not self._server.started:
            if datetime.datetime.now(datetime.timezone.utc) > deadline:
                raise RuntimeError("FakeDockhandServer failed to start within 5s")
            threading.Event().wait(0.02)

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._tmp_dir is not None:
            self._tmp_dir.cleanup()

    def __enter__(self) -> "FakeDockhandServer":
        self.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()
