"""FastAPI application factory, lifecycle management, and security middleware."""

import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.controllers.auth_controller import router as auth_router
from app.controllers.health_controller import router as health_router
from app.controllers.scan_controller import router as scan_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.core.redis import RedisService, create_redis_client
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker
from app.models import RefreshToken, ScanRecord, User  # noqa: F401


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Construct and configure the ScamShield AI FastAPI application."""
    settings = custom_settings or get_settings()
    configure_logging("DEBUG" if settings.debug else "INFO")

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncGenerator[None, None]:
        engine, session_factory = create_engine_and_sessionmaker(settings)
        if settings.environment in {"development", "test"} and settings.database_url.startswith(
            "sqlite"
        ):
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        redis_client = create_redis_client(settings)

        app_instance.state.settings = settings
        app_instance.state.engine = engine
        app_instance.state.session_factory = session_factory
        app_instance.state.redis_client = redis_client
        app_instance.state.redis_service = RedisService(redis_client)

        try:
            yield
        finally:
            if redis_client is not None:
                await redis_client.aclose()
            await engine.dispose()

    application = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description=(
            "ScamShield AI — Production scam detection platform analyzing suspicious text, "
            "URLs (via SSRF-hardened inspection), and screenshots with prompt-injection isolation."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    application.state.settings = settings

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
        expose_headers=[
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
            "X-Request-ID",
        ],
    )

    @application.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith(f"{settings.api_v1_prefix}/auth"):
            response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            )
        return response

    @application.exception_handler(SQLAlchemyError)
    async def database_exception_handler(
        request: Request,
        exc: SQLAlchemyError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Database is not connected or migrations have not been applied yet.",
                "code": "database_unavailable",
            },
        )

    @application.exception_handler(OSError)
    async def socket_exception_handler(
        request: Request,
        exc: OSError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Database service is unreachable. Configure DATABASE_URL for persistence and accounts.",
                "code": "database_unreachable",
            },
        )

    application.include_router(health_router, prefix=settings.api_v1_prefix)
    application.include_router(auth_router, prefix=settings.api_v1_prefix)
    application.include_router(scan_router, prefix=settings.api_v1_prefix)

    return application


app = create_app()
