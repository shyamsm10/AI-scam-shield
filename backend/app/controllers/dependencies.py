"""FastAPI dependencies for database sessions, auth, rate limiting, and CSRF checks."""

from collections.abc import AsyncGenerator
from typing import Annotated, cast

from fastapi import Depends, Header, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.redis import RateLimitResult, RedisService
from app.core.security import TokenError, decode_access_token, verify_csrf_token
from app.models.user import User
from app.repositories.user_repository import UserRepository

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    """Return Settings instance from app state or fallback singleton."""
    settings = getattr(request.app.state, "settings", None)
    return settings if isinstance(settings, Settings) else get_settings()


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """Yield a per-request async database session."""
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


def get_redis_service(request: Request) -> RedisService:
    """Return RedisService bound to app state."""
    return cast(RedisService, request.app.state.redis_service)


def get_client_ip(request: Request) -> str:
    """Extract client IP address safely."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


async def get_optional_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> User | None:
    """Return authenticated User if a valid Bearer JWT is supplied, else None."""
    if credentials is None:
        return None

    try:
        claims = decode_access_token(credentials.credentials, settings)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = await UserRepository(db).get_by_id(claims.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def get_current_user(
    user: Annotated[User | None, Depends(get_optional_current_user)],
) -> User:
    """Require an authenticated User."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def _apply_rate_limit_headers(response: Response, result: RateLimitResult) -> None:
    response.headers["X-RateLimit-Limit"] = str(result.limit)
    response.headers["X-RateLimit-Remaining"] = str(result.remaining)
    response.headers["X-RateLimit-Reset"] = str(result.reset_seconds)


async def enforce_scan_rate_limit(
    request: Request,
    response: Response,
    user: Annotated[User | None, Depends(get_optional_current_user)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> RateLimitResult:
    """Enforce tiered Redis sliding-window rate limits for public vs authenticated scans."""
    if user is not None:
        key = f"scan:user:{user.id}"
        limit = settings.auth_rate_limit_requests
        window = settings.auth_rate_limit_window_seconds
    else:
        client_ip = get_client_ip(request)
        key = f"scan:ip:{client_ip}"
        limit = settings.public_rate_limit_requests
        window = settings.public_rate_limit_window_seconds

    result = await redis_service.check_rate_limit(key, limit=limit, window_seconds=window)
    _apply_rate_limit_headers(response, result)

    if not result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded ({limit} scans per {window}s). "
                f"Retry in {result.reset_seconds} seconds or sign in for higher limits."
            ),
            headers={
                "Retry-After": str(result.reset_seconds),
                "X-RateLimit-Limit": str(result.limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(result.reset_seconds),
            },
        )
    return result


async def enforce_auth_rate_limit(
    request: Request,
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
) -> None:
    """Protect authentication endpoints against automated credential stuffing."""
    client_ip = get_client_ip(request)
    result = await redis_service.check_rate_limit(
        f"auth:ip:{client_ip}",
        limit=20,
        window_seconds=60,
    )
    if not result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many authentication requests. Retry in {result.reset_seconds} seconds.",
            headers={"Retry-After": str(result.reset_seconds)},
        )


def verify_cookie_csrf(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> None:
    """Verify Origin and double-submit CSRF cookie for cookie-auth endpoints."""
    origin = request.headers.get("origin")
    if origin and origin not in settings.cors_origin_list:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin not permitted.",
        )

    cookie_csrf = request.cookies.get(settings.csrf_cookie_name)
    if not verify_csrf_token(cookie_csrf, x_csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed.",
        )
