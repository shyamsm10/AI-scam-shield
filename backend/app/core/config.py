"""Application configuration loaded from environment variables."""

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings validated at startup."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "ScamShield AI"
    environment: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    # Security & JWT (must be provided via environment in staging/production)
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=120)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    refresh_cookie_name: str = "scamshield_refresh"
    csrf_cookie_name: str = "scamshield_csrf"

    # Brute-force protection
    auth_max_failed_attempts: int = Field(default=5, ge=3, le=20)
    auth_lockout_seconds: int = Field(default=900, ge=60, le=86400)

    # Database & Redis (set via DATABASE_URL / REDIS_URL env vars in production)
    database_url: str = "postgresql+asyncpg://localhost:5432/scamshield"
    redis_url: str = "memory://"

    # Rate limiting & Cache
    public_rate_limit_requests: int = Field(default=10, ge=1, le=1000)
    public_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    auth_rate_limit_requests: int = Field(default=60, ge=5, le=5000)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    scan_cache_ttl_seconds: int = Field(default=600, ge=0, le=86400)

    # AI Layer
    ai_provider: Literal["auto", "openai", "gemini", "heuristic"] = "auto"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"

    # SSRF Fetcher & Input Limits
    url_fetch_timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    url_fetch_max_bytes: int = Field(default=524288, ge=4096, le=2097152)
    url_fetch_max_redirects: int = Field(default=3, ge=0, le=5)
    max_text_length: int = Field(default=20000, ge=500, le=100000)
    max_image_bytes: int = Field(default=5 * 1024 * 1024, ge=102400, le=10 * 1024 * 1024)

    @model_validator(mode="after")
    def validate_secret_strength(self) -> "Settings":
        """Enforce strong JWT secrets in production/staging; generate ephemeral one in dev/test."""
        if not self.jwt_secret_key:
            if self.environment in {"production", "staging"}:
                raise ValueError(
                    "Production/staging requires JWT_SECRET_KEY of at least 64 characters."
                )
            self.jwt_secret_key = secrets.token_hex(32)
            return self

        if len(self.jwt_secret_key) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters.")

        if self.environment in {"production", "staging"} and (
            self.jwt_secret_key.startswith("<") or len(self.jwt_secret_key) < 64
        ):
            raise ValueError(
                "Production/staging requires a unique JWT_SECRET_KEY of at least 64 characters."
            )
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins cleanly."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
