"""Integration tests for text, URL, image scanning, SSRF rejection, and user history."""

import io
import socket

import httpx
import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from PIL import Image


@pytest.mark.asyncio
async def test_health_and_security_headers(client: AsyncClient) -> None:
    res = await client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert body["redis"] == "connected"
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"


@pytest.mark.asyncio
async def test_public_text_scan_and_authenticated_history_crud(client: AsyncClient) -> None:
    # Unauthenticated quick check works without Bearer token
    public_res = await client.post(
        "/api/v1/scans/text",
        json={
            "content": "URGENT: Your PayPal account is suspended! Confirm your OTP at http://paypa1-secure.xyz",
            "context": "SMS",
        },
    )
    assert public_res.status_code == 200
    pub_data = public_res.json()
    assert pub_data["verdict"] == "Dangerous"
    assert pub_data["confidence_score"] >= 75
    assert len(pub_data["red_flags"]) >= 2
    assert len(pub_data["next_steps"]) >= 2

    # Register user A
    reg_a = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "usera@scamshield.dev",
            "full_name": "User A",
            "password": "PasswordOne123!",
        },
    )
    token_a = reg_a.json()["access_token"]

    # Authenticated scan persists to DB (also tests Redis cache hit on same payload)
    auth_scan = await client.post(
        "/api/v1/scans/text",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "content": "URGENT: Your PayPal account is suspended! Confirm your OTP at http://paypa1-secure.xyz",
            "context": "SMS",
        },
    )
    assert auth_scan.status_code == 200
    scan_id = auth_scan.json()["id"]
    assert auth_scan.json()["cached"] is True

    # History lists the scan
    hist_res = await client.get(
        "/api/v1/scans/history",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert hist_res.status_code == 200
    hist = hist_res.json()
    assert hist["total"] == 1
    assert hist["stats"]["Dangerous"] == 1
    assert hist["items"][0]["id"] == scan_id

    # User B cannot access or delete User A's scan
    reg_b = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "userb@scamshield.dev",
            "full_name": "User B",
            "password": "PasswordTwo123!",
        },
    )
    token_b = reg_b.json()["access_token"]

    forbidden_get = await client.get(
        f"/api/v1/scans/{scan_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert forbidden_get.status_code == 404

    # User A can delete their own scan
    del_res = await client.delete(
        f"/api/v1/scans/{scan_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert del_res.status_code == 200


@pytest.mark.asyncio
async def test_url_scan_ssrf_block_and_mock_inspection(
    app_instance: FastAPI,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # SSRF attempt must be rejected with 422
    ssrf_res = await client.post(
        "/api/v1/scans/url",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert ssrf_res.status_code == 422
    assert "SSRF" in ssrf_res.json()["detail"]

    # Mock DNS + HTTP transport for a phishing page inspection
    async def fake_getaddrinfo(
        host: str, port: int, *args: object, **kwargs: object
    ) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    loop = __import__("asyncio").get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        html = (
            "<html><head><title>Microsoft Account Alert</title></head>"
            "<body><p>Urgent: verify your password immediately!</p>"
            "<a href='https://evil-drop.xyz/steal'>https://login.microsoftonline.com</a>"
            "<form action='https://evil-drop.xyz/post' method='POST'>"
            "<input type='password' name='pwd'></form></body></html>"
        )
        return httpx.Response(
            status_code=200,
            headers={"content-type": "text/html"},
            text=html,
        )

    app_instance.state.http_transport = httpx.MockTransport(handler)
    url_res = await client.post(
        "/api/v1/scans/url",
        json={"url": "https://micros0ft-verify-login.xyz/auth"},
    )
    assert url_res.status_code == 200
    data = url_res.json()
    assert data["verdict"] == "Dangerous"
    categories = {f["category"] for f in data["red_flags"]}
    assert "spoofed_domain" in categories
    assert "mismatched_link_text" in categories
    assert "credential_harvesting_form" in categories


@pytest.mark.asyncio
async def test_image_upload_scan_and_svg_rejection(client: AsyncClient) -> None:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(15, 25, 45)).save(buf, format="PNG")

    res = await client.post(
        "/api/v1/scans/image",
        files={"file": ("suspicious_sms.png", buf.getvalue(), "image/png")},
        data={"notes": "Text says send $500 gift card urgently to unlock package"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["input_type"] == "image"
    assert body["verdict"] in {"Suspicious", "Dangerous"}
    assert body["technical_signals"]["image_width"] == 64

    bad_res = await client.post(
        "/api/v1/scans/image",
        files={"file": ("xss.svg", b"<svg onload=alert(1)></svg>", "image/svg+xml")},
    )
    assert bad_res.status_code == 400
