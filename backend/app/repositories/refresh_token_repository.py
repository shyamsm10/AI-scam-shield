"""Repository for RefreshToken storage, rotation, and family revocation."""

import uuid
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.refresh_token import RefreshToken


class RefreshTokenRepository:
    """Manages persisted refresh token families for secure rotation."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        user_id: uuid.UUID,
        family_id: uuid.UUID,
        jti: str,
        token_hash: str,
        expires_at: datetime,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> RefreshToken:
        """Persist a new hashed refresh token record."""
        record = RefreshToken(
            user_id=user_id,
            family_id=family_id,
            jti=jti,
            token_hash=token_hash,
            expires_at=expires_at,
            user_agent=user_agent[:256] if user_agent else None,
            ip_address=ip_address[:64] if ip_address else None,
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get_by_token_hash(self, token_hash: str) -> RefreshToken | None:
        """Look up a refresh token record by its SHA-256 hash."""
        stmt = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def mark_rotated(self, token: RefreshToken, replaced_by_jti: str) -> None:
        """Revoke an existing refresh token and link it to its successor JTI."""
        token.is_revoked = True
        token.replaced_by_jti = replaced_by_jti
        await self._session.flush()

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        """Revoke every token in a rotation family (triggered on token reuse)."""
        stmt = (
            update(RefreshToken).where(RefreshToken.family_id == family_id).values(is_revoked=True)
        )
        await self._session.execute(stmt)
        await self._session.flush()

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> None:
        """Revoke all active refresh tokens for a user (e.g., global sign-out)."""
        stmt = update(RefreshToken).where(RefreshToken.user_id == user_id).values(is_revoked=True)
        await self._session.execute(stmt)
        await self._session.flush()
