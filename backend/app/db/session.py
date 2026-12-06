"""Async SQLAlchemy engine and session management."""

from collections.abc import AsyncGenerator
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings


def normalize_async_database_url(raw_url: str) -> tuple[str, dict[str, object]]:
    """Convert standard Postgres URLs and libpq SSL params into asyncpg-compatible form."""
    url = raw_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://") and "+asyncpg" not in url:
        url = "postgresql+asyncpg://" + url[len("postgresql://") :]

    if url.startswith("sqlite"):
        return url, {}

    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    connect_args: dict[str, object] = {}

    sslmode_vals = query.pop("sslmode", [])
    query.pop("channel_binding", None)
    if sslmode_vals and sslmode_vals[0].lower() in {"require", "verify-ca", "verify-full"}:
        connect_args["ssl"] = True

    clean_query = urlencode(query, doseq=True)
    normalized = urlunparse(parsed._replace(query=clean_query))
    return normalized, connect_args


def create_engine_and_sessionmaker(
    settings: Settings,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Create an async SQLAlchemy engine and sessionmaker configured for the environment."""
    db_url, connect_args = normalize_async_database_url(settings.database_url)
    is_sqlite = db_url.startswith("sqlite")
    engine_kwargs: dict[str, object] = {
        "echo": settings.debug,
        "pool_pre_ping": not is_sqlite,
    }
    if connect_args:
        engine_kwargs["connect_args"] = connect_args
    if not is_sqlite:
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    engine = create_async_engine(db_url, **engine_kwargs)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, session_factory


async def get_db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional database session."""
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
