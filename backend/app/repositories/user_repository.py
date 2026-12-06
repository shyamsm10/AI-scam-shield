"""Repository for User persistence and lockout updates."""

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


class UserRepository:
    """Typed CRUD operations for User records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        """Fetch a user by UUID."""
        stmt = select(User).where(User.id == user_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_email(self, email: str) -> User | None:
        """Fetch a user by normalized lowercase email."""
        normalized = email.strip().lower()
        stmt = select(User).where(User.email == normalized)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create(self, email: str, full_name: str, password_hash: str) -> User:
        """Create and flush a new User record."""
        user = User(
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
        )
        self._session.add(user)
        await self._session.flush()
        await self._session.refresh(user)
        return user

    async def update_password_hash(self, user: User, new_hash: str) -> None:
        """Upgrade stored password hash when Argon2 parameters increase."""
        user.password_hash = new_hash
        await self._session.flush()

    async def record_failed_attempt(
        self,
        user: User,
        locked_until: datetime | None,
    ) -> None:
        """Increment failed login attempt counter and optionally set lockout timestamp."""
        user.failed_login_attempts += 1
        if locked_until is not None:
            user.locked_until = locked_until
        await self._session.flush()

    async def reset_lockout(self, user: User) -> None:
        """Clear failed login counters after a successful authentication."""
        user.failed_login_attempts = 0
        user.locked_until = None
        await self._session.flush()
