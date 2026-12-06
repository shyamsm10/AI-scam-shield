"""Unit tests for password hashing, JWT validation, and CSRF protection."""

import uuid

import pytest

from app.core.config import Settings
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    decode_refresh_token,
    generate_csrf_token,
    hash_password,
    hash_token,
    verify_csrf_token,
    verify_password,
)


def test_argon2_password_hash_and_verify() -> None:
    pw = "CorrectHorseBatteryStaple!9"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$")
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPassword!9", hashed) is False


def test_access_and_refresh_token_roundtrip_and_type_isolation(test_settings: Settings) -> None:
    uid = uuid.uuid4()
    fid = uuid.uuid4()

    access_jwt, expires_in = create_access_token(uid, "user@example.com", test_settings)
    assert expires_in == test_settings.access_token_expire_minutes * 60
    claims = decode_access_token(access_jwt, test_settings)
    assert claims.user_id == uid
    assert claims.email == "user@example.com"

    refresh_jwt, jti, _ = create_refresh_token(uid, fid, test_settings)
    r_claims = decode_refresh_token(refresh_jwt, test_settings)
    assert r_claims.user_id == uid
    assert r_claims.family_id == fid
    assert r_claims.jti == jti

    # Type confusion prevention: refresh token cannot be used as access token
    with pytest.raises(TokenError):
        decode_access_token(refresh_jwt, test_settings)

    with pytest.raises(TokenError):
        decode_refresh_token(access_jwt, test_settings)


def test_token_hash_is_deterministic_and_non_plaintext() -> None:
    raw = "sample-secret-token"
    digest = hash_token(raw)
    assert len(digest) == 64
    assert digest != raw
    assert digest == hash_token(raw)


def test_csrf_double_submit_validation() -> None:
    token = generate_csrf_token()
    assert verify_csrf_token(token, token) is True
    assert verify_csrf_token(token, "tampered") is False
    assert verify_csrf_token(None, token) is False
    assert verify_csrf_token(token, None) is False


def test_production_rejects_weak_jwt_secret() -> None:
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="too-short",
        )

    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="",
        )
