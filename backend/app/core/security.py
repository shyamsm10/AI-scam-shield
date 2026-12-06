"""Cryptographic primitives for passwords, JWTs, refresh token rotation, and CSRF."""

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.core.config import Settings

# Argon2id tuned to OWASP recommendations (memory_cost=64 MiB, time_cost=3, parallelism=2)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


class TokenError(Exception):
    """Raised when a JWT or refresh token fails validation."""


@dataclass(frozen=True)
class AccessTokenClaims:
    """Validated claims extracted from a JWT access token."""

    user_id: uuid.UUID
    email: str
    jti: str
    expires_at: datetime


@dataclass(frozen=True)
class RefreshTokenPayload:
    """Validated claims extracted from a JWT refresh token."""

    user_id: uuid.UUID
    family_id: uuid.UUID
    jti: str
    expires_at: datetime


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_password_rehash(password_hash: str) -> bool:
    """Return True if the stored password hash parameters should be upgraded."""
    return _password_hasher.check_needs_rehash(password_hash)


def hash_token(raw_token: str) -> str:
    """Return a SHA-256 hex digest for storing refresh tokens without plaintext persistence."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(user_id: uuid.UUID, email: str, settings: Settings) -> tuple[str, int]:
    """Create a short-lived signed JWT access token and return (token, expires_in_seconds)."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    exp = now + expires_delta
    payload = {
        "sub": str(user_id),
        "email": email,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str, settings: Settings) -> AccessTokenClaims:
    """Decode and validate an access JWT, enforcing token type and signature."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "email", "type", "jti", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Invalid or expired access token") from exc

    if payload.get("type") != "access":
        raise TokenError("Invalid token type")

    try:
        user_id = uuid.UUID(str(payload["sub"]))
        exp_ts = int(payload["exp"])
    except (ValueError, TypeError) as exc:
        raise TokenError("Malformed token claims") from exc

    return AccessTokenClaims(
        user_id=user_id,
        email=str(payload["email"]),
        jti=str(payload["jti"]),
        expires_at=datetime.fromtimestamp(exp_ts, tz=UTC),
    )


def create_refresh_token(
    user_id: uuid.UUID,
    family_id: uuid.UUID,
    settings: Settings,
) -> tuple[str, str, datetime]:
    """Create a signed refresh JWT with a unique JTI and family ID for rotation tracking."""
    now = datetime.now(UTC)
    exp = now + timedelta(days=settings.refresh_token_expire_days)
    jti = str(uuid.uuid4())
    payload = {
        "sub": str(user_id),
        "fam": str(family_id),
        "type": "refresh",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, exp


def decode_refresh_token(token: str, settings: Settings) -> RefreshTokenPayload:
    """Decode and validate a refresh JWT."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "fam", "type", "jti", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Invalid or expired refresh token") from exc

    if payload.get("type") != "refresh":
        raise TokenError("Invalid token type")

    try:
        user_id = uuid.UUID(str(payload["sub"]))
        family_id = uuid.UUID(str(payload["fam"]))
        exp_ts = int(payload["exp"])
    except (ValueError, TypeError) as exc:
        raise TokenError("Malformed refresh token claims") from exc

    return RefreshTokenPayload(
        user_id=user_id,
        family_id=family_id,
        jti=str(payload["jti"]),
        expires_at=datetime.fromtimestamp(exp_ts, tz=UTC),
    )


def generate_csrf_token() -> str:
    """Generate a high-entropy double-submit CSRF token."""
    return secrets.token_urlsafe(32)


def verify_csrf_token(cookie_token: str | None, header_token: str | None) -> bool:
    """Constant-time validation of double-submit CSRF cookie vs request header."""
    if not cookie_token or not header_token:
        return False
    return hmac.compare_digest(cookie_token, header_token)
