"""Authentication and user profile schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    """User registration payload."""

    email: EmailStr = Field(examples=["analyst@scamshield.dev"])
    full_name: str = Field(min_length=2, max_length=120, examples=["Alex Rivera"])
    password: str = Field(min_length=12, max_length=128, examples=["CorrectHorseBatteryStaple!9"])

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        """Enforce strong password policy (length >= 12, mixed classes)."""
        has_upper = any(c.isupper() for c in v)
        has_lower = any(c.islower() for c in v)
        has_digit = any(c.isdigit() for c in v)
        if not (has_upper and has_lower and has_digit):
            raise ValueError("Password must include uppercase, lowercase, and numeric characters.")
        return v


class LoginRequest(BaseModel):
    """Email/password authentication request."""

    email: EmailStr = Field(examples=["analyst@scamshield.dev"])
    password: str = Field(min_length=1, max_length=128)


class UserProfile(BaseModel):
    """Authenticated user representation (never exposes password hashes)."""

    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    """JWT access token response (refresh token is delivered via HttpOnly cookie)."""

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int = Field(description="Access token lifetime in seconds")
    user: UserProfile


class MessageResponse(BaseModel):
    """Simple confirmation message."""

    message: str
