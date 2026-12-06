"""Integration tests for JWT auth, refresh rotation, reuse detection, CSRF, and lockout."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_register_login_me_and_logout_flow(client: AsyncClient) -> None:
    reg_res = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "Analyst@ScamShield.dev",
            "full_name": "Alex Rivera",
            "password": "CorrectHorseBatteryStaple!9",
        },
    )
    assert reg_res.status_code == 201
    assert reg_res.headers.get("cache-control") == "no-store"
    reg_data = reg_res.json()
    assert reg_data["user"]["email"] == "analyst@scamshield.dev"
    assert "scamshield_refresh" in reg_res.cookies
    assert "scamshield_csrf" in reg_res.cookies

    me_res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {reg_data['access_token']}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["full_name"] == "Alex Rivera"

    csrf = client.cookies.get("scamshield_csrf")
    logout_res = await client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": csrf or ""},
    )
    assert logout_res.status_code == 200


@pytest.mark.asyncio
async def test_refresh_rotation_and_reuse_revokes_family(client: AsyncClient) -> None:
    await client.post(
        "/api/v1/auth/register",
        json={
            "email": "rotate@scamshield.dev",
            "full_name": "Morgan Lee",
            "password": "StrongPassword123!",
        },
    )
    old_refresh = client.cookies.get("scamshield_refresh")
    csrf = client.cookies.get("scamshield_csrf")
    assert old_refresh and csrf

    # Missing CSRF header must be rejected
    no_csrf_res = await client.post("/api/v1/auth/refresh")
    assert no_csrf_res.status_code == 403

    # Valid refresh rotates token
    rot_res = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": csrf},
    )
    assert rot_res.status_code == 200
    new_refresh = rot_res.cookies.get("scamshield_refresh")
    new_csrf = rot_res.cookies.get("scamshield_csrf")
    assert new_refresh and new_refresh != old_refresh

    # Simulate attacker replaying the OLD refresh token -> triggers family revocation
    client.cookies.set("scamshield_refresh", old_refresh)
    replay_res = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": new_csrf or csrf},
    )
    assert replay_res.status_code == 401
    assert "reuse detected" in replay_res.json()["detail"].lower()

    # Now even the newer rotated token in the same family must be rejected
    client.cookies.set("scamshield_refresh", new_refresh)
    after_revocation_res = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": new_csrf or csrf},
    )
    assert after_revocation_res.status_code == 401


@pytest.mark.asyncio
async def test_brute_force_lockout_triggers_423(client: AsyncClient) -> None:
    await client.post(
        "/api/v1/auth/register",
        json={
            "email": "locked@scamshield.dev",
            "full_name": "Taylor Kim",
            "password": "ValidPassword123!",
        },
    )

    # Test settings set auth_max_failed_attempts=3
    for _ in range(2):
        r = await client.post(
            "/api/v1/auth/login",
            json={"email": "locked@scamshield.dev", "password": "WrongPassword123!"},
        )
        assert r.status_code == 401

    r3 = await client.post(
        "/api/v1/auth/login",
        json={"email": "locked@scamshield.dev", "password": "WrongPassword123!"},
    )
    assert r3.status_code == 423
    assert "Retry-After" in r3.headers

    # Even the correct password is blocked while locked out
    r4 = await client.post(
        "/api/v1/auth/login",
        json={"email": "locked@scamshield.dev", "password": "ValidPassword123!"},
    )
    assert r4.status_code == 423
