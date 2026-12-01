"""FastAPI application factory (ADR-0005, design 3.12)."""

import logging
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from psycopg import OperationalError
from psycopg_pool import PoolTimeout
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api import routes, stream
from api.auth import LoginRateLimiter, SessionStore
from api.config import Settings, load_settings
from api.db import Pools, make_pool, open_pool
from api.security import PasswordVerifier

log = logging.getLogger(__name__)

_SECURITY_HEADERS = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
)


class SecurityHeadersMiddleware:
    """Adds no-store and hardening headers to every response. Pure ASGI (not
    BaseHTTPMiddleware) so SSE streams are not buffered and client disconnects still
    cancel the stream."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                present = {name.lower() for name, _ in message.get("headers", [])}
                headers = list(message.get("headers", []))
                headers += [(n, v) for n, v in _SECURITY_HEADERS if n not in present]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


# The Next.js static export (ADR-0005, T6.5). Built with `npm run build` in dashboard/.
DEFAULT_STATIC_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "out"


def create_app(settings: Settings | None = None, static_dir: Path | None = None) -> FastAPI:
    """Build the app. ``settings`` defaults to the environment (``load_settings``).
    ``static_dir`` is the dashboard export to serve at ``/``; it defaults to
    ``dashboard/out`` and is skipped when that directory does not exist."""
    static_root = DEFAULT_STATIC_DIR if static_dir is None else static_dir
    cfg = settings if settings is not None else load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            admin_pool = make_pool(cfg.admin_database_url, read_only=False)
            judge_pool = make_pool(cfg.judge_database_url, read_only=True)
            await open_pool(admin_pool)
            stack.push_async_callback(admin_pool.close)
            await open_pool(judge_pool)
            stack.push_async_callback(judge_pool.close)

            verifier = PasswordVerifier()
            await verifier.warm_up()

            broadcaster = stream.Broadcaster(
                listen_url=cfg.judge_database_url,
                pool=judge_pool,
                max_per_user=cfg.max_streams_per_user,
                queue_size=cfg.stream_queue_size,
            )
            broadcaster.start()
            stack.push_async_callback(broadcaster.stop)
            await broadcaster.wait_ready(timeout=10)

            app.state.pools = Pools(admin=admin_pool, judge=judge_pool)
            app.state.verifier = verifier
            app.state.broadcaster = broadcaster
            yield

    # No interactive docs or schema endpoint: they would describe the API to anyone who can
    # reach the port, before login.
    app = FastAPI(
        title="Haunted House Dashboard API",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg
    app.state.sessions = SessionStore(cfg.login_session_ttl_seconds, cfg.max_login_sessions)
    app.state.limiter = LoginRateLimiter(
        window_seconds=cfg.login_window_seconds,
        max_per_ip=cfg.login_max_failures_per_ip,
        max_per_user=cfg.login_max_failures_per_user,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(routes.router)
    app.include_router(stream.router)

    # Unknown /api paths get a JSON 404 instead of the static site's HTML page. Registered
    # after the real routes, so they always win.
    @app.api_route(
        "/api/{rest:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    async def api_not_found(rest: str) -> JSONResponse:
        return JSONResponse({"detail": "not found"}, status_code=404)

    # Mounted last so every /api route above wins. The export is plain files; no Node.js runs.
    if static_root.is_dir():
        app.mount("/", StaticFiles(directory=static_root, html=True, follow_symlink=False))
    else:
        log.warning("dashboard export not found at %s; serving the API only", static_root)

    @app.exception_handler(OperationalError)
    @app.exception_handler(PoolTimeout)
    async def database_unavailable(request: Request, exc: Exception) -> JSONResponse:
        log.error("database unavailable on %s: %r", request.url.path, exc)
        return JSONResponse({"detail": "database unavailable"}, status_code=503)

    return app
