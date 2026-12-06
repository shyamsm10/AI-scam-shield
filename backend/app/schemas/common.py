"""Shared response schemas for healthchecks and standardized errors."""

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Service liveness and dependency readiness status."""

    status: str = Field(examples=["ok"])
    environment: str = Field(examples=["production"])
    database: str = Field(examples=["connected"])
    redis: str = Field(examples=["connected"])
    ai_provider: str = Field(examples=["heuristic"])


class ErrorResponse(BaseModel):
    """Consistent API error envelope."""

    detail: str = Field(examples=["Rate limit exceeded. Try again in 42 seconds."])
    code: str = Field(examples=["rate_limit_exceeded"])
