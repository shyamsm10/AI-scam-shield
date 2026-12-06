"""Scam analysis endpoints (public rate-limited quick checks & authenticated history)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.controllers.dependencies import (
    enforce_scan_rate_limit,
    get_app_settings,
    get_current_user,
    get_db,
    get_optional_current_user,
    get_redis_service,
)
from app.core.config import Settings
from app.core.redis import RateLimitResult, RedisService
from app.models.user import User
from app.schemas.auth import MessageResponse
from app.schemas.common import ErrorResponse
from app.schemas.scan import (
    InputType,
    ScanHistoryListResponse,
    ScanResponse,
    TextScanRequest,
    UrlScanRequest,
    VerdictType,
)
from app.services.scan_service import ScanService

router = APIRouter(prefix="/scans", tags=["Scam Detection"])


def _build_scan_service(
    request: Request,
    db: AsyncSession,
    redis_service: RedisService,
    settings: Settings,
) -> ScanService:
    transport = getattr(request.app.state, "http_transport", None)
    return ScanService(
        session=db,
        redis_service=redis_service,
        settings=settings,
        http_transport=transport,
    )


@router.post(
    "/text",
    response_model=ScanResponse,
    summary="Analyze suspicious text, email, SMS, or offer",
    responses={
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
async def scan_text(
    payload: TextScanRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    user: Annotated[User | None, Depends(get_optional_current_user)],
    _rate_limit: Annotated[RateLimitResult, Depends(enforce_scan_rate_limit)],
) -> ScanResponse:
    """Analyze pasted messages, emails, or offers with prompt-injection isolation.

    Unauthenticated requests are rate-limited by IP and return transient results.
    Authenticated requests automatically persist results to the user's scan history.
    """
    service = _build_scan_service(request, db, redis_service, settings)
    return await service.scan_text(
        content=payload.content,
        context=payload.context,
        user_id=user.id if user else None,
    )


@router.post(
    "/url",
    response_model=ScanResponse,
    summary="Inspect a URL safely (SSRF-hardened) for phishing & fraud",
    responses={
        422: {"model": ErrorResponse, "description": "URL rejected by validation or SSRF policy"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
async def scan_url(
    payload: UrlScanRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    user: Annotated[User | None, Depends(get_optional_current_user)],
    _rate_limit: Annotated[RateLimitResult, Depends(enforce_scan_rate_limit)],
) -> ScanResponse:
    """Inspect a submitted URL using DNS-pinned, private-IP-blocking SSRF protections."""
    service = _build_scan_service(request, db, redis_service, settings)
    return await service.scan_url(
        url=payload.url,
        user_id=user.id if user else None,
    )


@router.post(
    "/image",
    response_model=ScanResponse,
    summary="Analyze an uploaded screenshot or image for scam indicators",
    responses={
        400: {"model": ErrorResponse, "description": "Unsupported or oversized image"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
async def scan_image(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    user: Annotated[User | None, Depends(get_optional_current_user)],
    _rate_limit: Annotated[RateLimitResult, Depends(enforce_scan_rate_limit)],
    file: Annotated[UploadFile, File(description="PNG, JPEG, WEBP, or GIF screenshot (max 5 MB)")],
    notes: Annotated[
        str | None,
        Form(max_length=2000, description="Optional visible text or context from the screenshot"),
    ] = None,
) -> ScanResponse:
    """Validate magic bytes, strip EXIF metadata, and analyze a screenshot for scams."""
    raw_bytes = await file.read(settings.max_image_bytes + 1)
    service = _build_scan_service(request, db, redis_service, settings)
    return await service.scan_image(
        filename=file.filename or "screenshot.png",
        raw_bytes=raw_bytes,
        notes=notes,
        user_id=user.id if user else None,
    )


@router.get(
    "/history",
    response_model=ScanHistoryListResponse,
    summary="List authenticated user's scan history",
)
async def list_scan_history(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    current_user: Annotated[User, Depends(get_current_user)],
    verdict: Annotated[VerdictType | None, Query(description="Filter by verdict")] = None,
    input_type: Annotated[InputType | None, Query(description="Filter by input type")] = None,
    search: Annotated[
        str | None, Query(max_length=120, description="Search preview or summary")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanHistoryListResponse:
    """Return paginated scan history and threat distribution for the signed-in user."""
    service = _build_scan_service(request, db, redis_service, settings)
    return await service.get_history(
        user_id=current_user.id,
        verdict=verdict,
        input_type=input_type,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    summary="Get details of a specific persisted scan",
    responses={404: {"model": ErrorResponse, "description": "Scan not found"}},
)
async def get_scan_detail(
    scan_id: uuid.UUID,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> ScanResponse:
    """Fetch a saved scan record owned by the authenticated user."""
    service = _build_scan_service(request, db, redis_service, settings)
    return await service.get_scan_detail(scan_id=scan_id, user_id=current_user.id)


@router.delete(
    "/{scan_id}",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Delete a persisted scan from history",
    responses={404: {"model": ErrorResponse, "description": "Scan not found"}},
)
async def delete_scan(
    scan_id: uuid.UUID,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> MessageResponse:
    """Delete a saved scan owned by the authenticated user."""
    service = _build_scan_service(request, db, redis_service, settings)
    await service.delete_scan(scan_id=scan_id, user_id=current_user.id)
    return MessageResponse(message="Scan deleted.")
