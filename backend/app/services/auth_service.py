"""Authentication service with Argon2id, brute-force lockout, and refresh rotation."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.redis import RedisService
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
    hash_password,
    hash_token,
    needs_password_rehash,
    verify_password,
)
from app.models.user import User
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import TokenResponse, UserProfile


class AuthService:
    """Handles registration, login, brute-force mitigation, and refresh token rotation."""

    def __init__(
        self,
        session: AsyncSession,
        redis_service: RedisService,
        settings: Settings,
    ) -> None:
        self._session = session
        self._users = UserRepository(session)
        self._refresh_tokens = RefreshTokenRepository(session)
        self._redis = redis_service
        self._settings = settings

    async def register(
        self,
        *,
        email: str,
        full_name: str,
        password: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[TokenResponse, str]:
        """Register a new user account and issue initial access + refresh tokens."""
        existing = await self._users.get_by_email(email)
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )

        pw_hash = hash_password(password)
        user = await self._users.create(
            email=email,
            full_name=full_name,
            password_hash=pw_hash,
        )
        return await self._issue_session_tokens(
            user=user,
            family_id=uuid.uuid4(),
            user_agent=user_agent,
            ip_address=ip_address,
        )

    async def login(
        self,
        *,
        email: str,
        password: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[TokenResponse, str]:
        """Authenticate a user with brute-force lockout protection."""
        normalized_email = email.strip().lower()
        lock_key = f"email:{normalized_email}"

        # Check Redis fast lockout first
        remaining_lock = await self._redis.is_login_locked(lock_key)
        if remaining_lock > 0:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Account temporarily locked due to failed attempts. Retry in {remaining_lock}s.",
                headers={"Retry-After": str(remaining_lock)},
            )

        user = await self._users.get_by_email(normalized_email)
        now = datetime.now(UTC)

        # Also enforce DB-backed lockout if Redis restarted
        if user is not None and user.locked_until is not None:
            locked_until = (
                user.locked_until
                if user.locked_until.tzinfo is not None
                else user.locked_until.replace(tzinfo=UTC)
            )
            if locked_until > now:
                wait_sec = max(1, int((locked_until - now).total_seconds()))
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"Account temporarily locked due to failed attempts. Retry in {wait_sec}s.",
                    headers={"Retry-After": str(wait_sec)},
                )

        if user is None or not verify_password(password, user.password_hash):
            attempts, locked = await self._redis.record_failed_login(
                lock_key,
                max_attempts=self._settings.auth_max_failed_attempts,
                lockout_seconds=self._settings.auth_lockout_seconds,
            )
            if user is not None:
                lock_ts = (
                    now + timedelta(seconds=self._settings.auth_lockout_seconds) if locked else None
                )
                await self._users.record_failed_attempt(user, lock_ts)
                await self._session.commit()

            if locked:
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=(
                        "Too many failed login attempts. Account locked for "
                        f"{self._settings.auth_lockout_seconds} seconds."
                    ),
                    headers={"Retry-After": str(self._settings.auth_lockout_seconds)},
                )

            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
                headers={"X-Failed-Attempts": str(attempts)},
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User account is disabled.",
            )

        if needs_password_rehash(user.password_hash):
            await self._users.update_password_hash(user, hash_password(password))

        await self._users.reset_lockout(user)
        await self._redis.clear_failed_logins(lock_key)

        return await self._issue_session_tokens(
            user=user,
            family_id=uuid.uuid4(),
            user_agent=user_agent,
            ip_address=ip_address,
        )

    async def refresh(
        self,
        *,
        raw_refresh_token: str | None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[TokenResponse, str]:
        """Rotate a refresh token, revoking the entire family on token reuse."""
        if not raw_refresh_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing refresh token.",
            )

        try:
            payload = decode_refresh_token(raw_refresh_token, self._settings)
        except TokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token.",
            ) from exc

        token_hash = hash_token(raw_refresh_token)
        stored = await self._refresh_tokens.get_by_token_hash(token_hash)
        if stored is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not recognized.",
            )

        # Token reuse detection: if a previously rotated/revoked token is presented,
        # an attacker or leaked cookie may be replaying it — revoke the whole family.
        if stored.is_revoked:
            await self._refresh_tokens.revoke_family(stored.family_id)
            await self._session.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected. Session family revoked; please sign in again.",
            )

        expires_at = (
            stored.expires_at
            if stored.expires_at.tzinfo is not None
            else stored.expires_at.replace(tzinfo=UTC)
        )
        if expires_at <= datetime.now(UTC):
            await self._refresh_tokens.revoke_family(stored.family_id)
            await self._session.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token expired.",
            )

        user = await self._users.get_by_id(payload.user_id)
        if user is None or not user.is_active:
            await self._refresh_tokens.revoke_family(stored.family_id)
            await self._session.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account unavailable.",
            )

        token_response, new_raw_refresh, new_jti = await self._issue_session_tokens_internal(
            user=user,
            family_id=stored.family_id,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        await self._refresh_tokens.mark_rotated(stored, replaced_by_jti=new_jti)
        return token_response, new_raw_refresh

    async def logout(self, raw_refresh_token: str | None) -> None:
        """Revoke the active refresh token family on logout."""
        if not raw_refresh_token:
            return
        token_hash = hash_token(raw_refresh_token)
        stored = await self._refresh_tokens.get_by_token_hash(token_hash)
        if stored is not None:
            await self._refresh_tokens.revoke_family(stored.family_id)

    async def _issue_session_tokens(
        self,
        *,
        user: User,
        family_id: uuid.UUID,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[TokenResponse, str]:
        token_response, raw_refresh, _ = await self._issue_session_tokens_internal(
            user=user,
            family_id=family_id,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        return token_response, raw_refresh

    async def _issue_session_tokens_internal(
        self,
        *,
        user: User,
        family_id: uuid.UUID,
        user_agent: str | None,
        ip_address: str | None,
    ) -> tuple[TokenResponse, str, str]:
        access_token, expires_in = create_access_token(user.id, user.email, self._settings)
        raw_refresh, jti, refresh_exp = create_refresh_token(user.id, family_id, self._settings)
        await self._refresh_tokens.create(
            user_id=user.id,
            family_id=family_id,
            jti=jti,
            token_hash=hash_token(raw_refresh),
            expires_at=refresh_exp,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        response = TokenResponse(
            access_token=access_token,
            expires_in=expires_in,
            user=UserProfile.model_validate(user),
        )
        return response, raw_refresh, jti
