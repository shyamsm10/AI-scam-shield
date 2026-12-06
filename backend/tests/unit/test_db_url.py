"""Unit tests for async database URL normalization (Neon/Vercel Postgres compatibility)."""

from app.db.session import normalize_async_database_url


def test_normalizes_postgres_schemes_and_sslmode() -> None:
    sample_url = (
        "postgres://dbrole@ep-cool-host.us-east-2.aws.neon.tech/neondb"
        "?sslmode=require&channel_binding=require"
    )
    url, kwargs = normalize_async_database_url(sample_url)
    assert url.startswith("postgresql+asyncpg://")
    assert "sslmode" not in url
    assert "channel_binding" not in url
    assert kwargs == {"ssl": True}


def test_preserves_sqlite_memory_url() -> None:
    url, kwargs = normalize_async_database_url("sqlite+aiosqlite:///:memory:")
    assert url == "sqlite+aiosqlite:///:memory:"
    assert kwargs == {}
