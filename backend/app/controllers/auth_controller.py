"""Authentication endpoints with refresh token rotation and HttpOnly cookies."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.controllers.dependencies import (
    enforce_auth_rate_limit,
    get_app_settings,
    get_client_ip,
    get_current_user,
    get_db,
    get_redis_service,
    verify_cookie_csrf,
)
from app.core.config import Settings
from app.core.redis import RedisService
from app.core.security import generate_csrf_token
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    TokenResponse,
    UserProfile,
)
from app.schemas.common import ErrorResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _set_auth_cookies(
    response: Response,
    *,
    refresh_token: str,
    settings: Settings,
) -> None:
    max_age = settings.refresh_token_expire_days * 86400
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=max_age,
        path=f"{settings.api_v1_prefix}/auth",
    )
    # Double-submit CSRF cookie readable by SPA JavaScript to echo in X-CSRF-Token
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=generate_csrf_token(),
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=max_age,
        path="/",
    )


def _clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path=f"{settings.api_v1_prefix}/auth",
    )
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
    responses={
        409: {"model": ErrorResponse, "description": "Email already registered"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Create a new user with Argon2id password hashing and issue rotated session tokens."""
    service = AuthService(db, redis_service, settings)
    token_resp, raw_refresh = await service.register(
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=get_client_ip(request),
    )
    _set_auth_cookies(response, refresh_token=raw_refresh, settings=settings)
    return token_resp


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate with email and password",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid credentials"},
        423: {"model": ErrorResponse, "description": "Account locked after failed attempts"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Verify credentials with brute-force lockout protection and issue JWT + refresh cookie."""
    service = AuthService(db, redis_service, settings)
    token_resp, raw_refresh = await service.login(
        email=payload.email,
        password=payload.password,
        user_agent=request.headers.get("user-agent"),
        ip_address=get_client_ip(request),
    )
    _set_auth_cookies(response, refresh_token=raw_refresh, settings=settings)
    return token_resp


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token and issue fresh access JWT",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid, expired, or reused refresh token"},
        403: {"model": ErrorResponse, "description": "CSRF verification failed"},
    },
    dependencies=[Depends(verify_cookie_csrf)],
)
async def refresh_session(
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Perform refresh token rotation; revokes entire session family if token reuse is detected."""
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    service = AuthService(db, redis_service, settings)
    token_resp, new_raw_refresh = await service.refresh(
        raw_refresh_token=raw_refresh,
        user_agent=request.headers.get("user-agent"),
        ip_address=get_client_ip(request),
    )
    _set_auth_cookies(response, refresh_token=new_raw_refresh, settings=settings)
    return token_resp


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Sign out and revoke active refresh token family",
    dependencies=[Depends(verify_cookie_csrf)],
)
async def logout(
    request: Request,
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> MessageResponse:
    """Revoke the current refresh token family and clear session cookies."""
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    service = AuthService(db, redis_service, settings)
    await service.logout(raw_refresh)
    _clear_auth_cookies(response, settings)
    return MessageResponse(message="Signed out successfully.")


@router.get(
    "/me",
    response_model=UserProfile,
    summary="Retrieve current authenticated user profile",
)
async def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserProfile:
    """Return profile metadata for the authenticated user."""
    return UserProfile.model_validate(current_user)
