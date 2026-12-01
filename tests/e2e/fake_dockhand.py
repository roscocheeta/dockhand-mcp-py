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

        return Starlette(
            routes=[
                Route("/api/auth/login", login, methods=["POST"]),
                Route("/api/health", health, methods=["GET"]),
                Route("/api/environments", environments, methods=["GET"]),
                Route("/api/environments/{id:int}/build-cache-prune", env_build_cache_prune, methods=["GET", "POST", "PUT"]),
                Route("/api/containers", containers, methods=["GET"]),
                Route("/api/containers/{cid}/logs", container_logs, methods=["GET"]),
                Route("/api/containers/{cid}/files/content", container_file_content, methods=["GET"]),
                Route("/api/containers/{cid}/start", container_start, methods=["POST"]),
                Route("/api/stacks", stacks, methods=["GET"]),
                Route("/api/stacks/{name}/deploy", stack_deploy, methods=["POST"]),
                Route("/api/git/stacks", git_stacks, methods=["GET"]),
                Route("/api/vulnerabilities/count", vuln_count, methods=["GET"]),
                Route("/api/prune/build-cache", prune_build_cache, methods=["POST"]),
                Route("/api/redirect-test", redirect_endpoint, methods=["GET"]),
                Route("/api/changelog", changelog, methods=["GET"]),
            ]
        )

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
