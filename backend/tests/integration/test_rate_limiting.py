"""Integration tests for Redis-backed public and authenticated rate limiting."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_public_rate_limit_enforces_429_and_headers(client: AsyncClient) -> None:
    # test_settings configures public_rate_limit_requests=3
    for idx in range(3):
        res = await client.post(
            "/api/v1/scans/text",
            json={"content": f"Hello, checking normal newsletter message #{idx}."},
        )
        assert res.status_code == 200
        assert res.headers["x-ratelimit-limit"] == "3"
        assert res.headers["x-ratelimit-remaining"] == str(2 - idx)

    blocked = await client.post(
        "/api/v1/scans/text",
        json={"content": "Fourth unauthenticated request should be rate limited."},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert blocked.headers["x-ratelimit-remaining"] == "0"
    assert "Rate limit exceeded" in blocked.json()["detail"]


@pytest.mark.asyncio
async def test_authenticated_user_gets_higher_rate_limit_tier(client: AsyncClient) -> None:
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "tier@scamshield.dev",
            "full_name": "Tier User",
            "password": "TierPassword123!",
        },
    )
    token = reg.json()["access_token"]

    for idx in range(5):
        res = await client.post(
            "/api/v1/scans/text",
            headers={"Authorization": f"Bearer {token}"},
            json={"content": f"Authenticated scan payload number {idx}."},
        )
        assert res.status_code == 200
        assert res.headers["x-ratelimit-limit"] == "20"
