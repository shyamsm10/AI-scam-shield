"""Health and readiness probe endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.controllers.dependencies import get_app_settings, get_db, get_redis_service
from app.core.config import Settings
from app.core.redis import RedisService
from app.schemas.common import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health and dependency readiness",
)
async def health_check(
    db: Annotated[AsyncSession, Depends(get_db)],
    redis_service: Annotated[RedisService, Depends(get_redis_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> HealthResponse:
    """Verify API process, PostgreSQL database connectivity, and Redis availability."""
    db_status = "connected"
    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        db_status = "disconnected"

    redis_ok = await redis_service.ping()
    redis_status = "connected" if redis_ok else "disconnected"
    overall = "ok" if db_status == "connected" and redis_status == "connected" else "degraded"

    return HealthResponse(
        status=overall,
        environment=settings.environment,
        database=db_status,
        redis=redis_status,
        ai_provider=settings.ai_provider,
    )
