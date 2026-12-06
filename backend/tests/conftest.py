"""Shared pytest fixtures for unit and integration tests."""

import os
import secrets
from collections.abc import AsyncGenerator

import fakeredis.aioredis
import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.redis import RedisService
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Provide deterministic test settings (uses TEST_DATABASE_URL if provided, else SQLite)."""
    db_url = os.environ.get("TEST_DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    return Settings(
        environment="test",
        debug=False,
        database_url=db_url,
        redis_url="memory://",
        jwt_secret_key=secrets.token_hex(32),
        ai_provider="heuristic",
        public_rate_limit_requests=3,
        public_rate_limit_window_seconds=60,
        auth_rate_limit_requests=20,
        auth_rate_limit_window_seconds=60,
        auth_max_failed_attempts=3,
        auth_lockout_seconds=120,
        cookie_secure=False,
        scan_cache_ttl_seconds=60,
    )


@pytest_asyncio.fixture
async def app_instance(test_settings: Settings) -> AsyncGenerator[FastAPI, None]:
    """Create a FastAPI app wired with an isolated test database and FakeRedis."""
    app = create_app(test_settings)
    engine, session_factory = create_engine_and_sessionmaker(test_settings)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    app.state.settings = test_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.redis_client = fake_redis
    app.state.redis_service = RedisService(fake_redis)

    try:
        yield app
    finally:
        await fake_redis.aclose()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()


@pytest_asyncio.fixture
async def client(app_instance: FastAPI) -> AsyncGenerator[AsyncClient, None]:
    """HTTPX AsyncClient targeting the test FastAPI application."""
    transport = ASGITransport(app=app_instance)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest_asyncio.fixture
async def db_session(app_instance: FastAPI) -> AsyncGenerator[AsyncSession, None]:
    """Direct database session for repository/service assertions."""
    async with app_instance.state.session_factory() as session:
        yield session


def make_mock_transport(
    handler: object,
) -> httpx.MockTransport:
    """Helper to construct an HTTPX MockTransport for SSRF-safe fetcher tests."""
    return httpx.MockTransport(handler)  # type: ignore[arg-type]
