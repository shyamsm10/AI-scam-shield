"""Scam analysis request, structured AI verdict, and scan history schemas."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

VerdictType = Literal["Safe", "Suspicious", "Dangerous"]
SeverityType = Literal["low", "medium", "high", "critical"]
InputType = Literal["text", "url", "image"]


class RedFlag(BaseModel):
    """A concrete, human-readable scam indicator detected in the submission."""

    category: str = Field(
        description="Normalized threat category (e.g., spoofed_domain, urgency_manipulation).",
        examples=["spoofed_domain"],
    )
    title: str = Field(
        description="Short plain-language heading for the indicator.",
        examples=["Lookalike PayPal Domain Detected"],
    )
    explanation: str = Field(
        description="Clear explanation of why this indicator signals potential fraud.",
        examples=[
            "The domain 'paypa1-security-alert.xyz' substitutes the digit '1' for 'l' and uses a high-abuse '.xyz' TLD."
        ],
    )
    severity: SeverityType = Field(examples=["critical"])
    evidence: str | None = Field(
        default=None,
        description="Sanitized excerpt or observed artifact supporting this finding.",
        examples=["paypa1-security-alert.xyz"],
    )


class TextScanRequest(BaseModel):
    """Submission of suspicious SMS, email body, chat message, or offer text."""

    content: str = Field(
        min_length=5,
        max_length=20000,
        description="Raw suspicious message, email, or offer text to evaluate.",
        examples=[
            "URGENT: Your Chase account is suspended! Verify at https://chase-verify-login.top within 2 hours."
        ],
    )
    context: str | None = Field(
        default=None,
        max_length=500,
        description="Optional context such as where the message arrived (SMS, Email, WhatsApp).",
        examples=["SMS from unknown number"],
    )


class UrlScanRequest(BaseModel):
    """Submission of a URL for SSRF-safe inspection and phishing/fraud analysis."""

    url: str = Field(
        min_length=4,
        max_length=2048,
        description="HTTP or HTTPS URL to inspect safely.",
        examples=["https://paypa1-secure-verify.xyz/login"],
    )

    @field_validator("url")
    @classmethod
    def normalize_and_validate_scheme(cls, v: str) -> str:
        """Trim whitespace and enforce http/https URL scheme."""
        cleaned = v.strip()
        lower = cleaned.lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            raise ValueError("URL must begin with http:// or https://")
        return cleaned


class ScanAnalysisResult(BaseModel):
    """Core structured verdict produced by the AI + deterministic threat engine."""

    verdict: VerdictType = Field(examples=["Dangerous"])
    confidence_score: int = Field(
        ge=0,
        le=100,
        description="Confidence score from 0 to 100.",
        examples=[94],
    )
    summary: str = Field(
        description="Plain-language executive summary of the threat assessment.",
        examples=[
            "High-confidence credential phishing attempt impersonating PayPal using a lookalike domain and artificial urgency."
        ],
    )
    red_flags: list[RedFlag] = Field(default_factory=list)
    next_steps: list[str] = Field(
        default_factory=list,
        description="Concrete, actionable safety guidance for the user.",
    )
    technical_signals: dict[str, Any] = Field(
        default_factory=dict,
        description="Deterministic telemetry (domain age/TLD signals, extracted URLs, HTTP status, image metadata).",
    )


class ScanResponse(ScanAnalysisResult):
    """Full API response returned after completing a scan."""

    id: uuid.UUID
    input_type: InputType
    input_preview: str
    analysis_mode: str = Field(examples=["hybrid_ai", "deterministic_heuristic"])
    cached: bool = False
    created_at: datetime


class ScanHistoryListResponse(BaseModel):
    """Paginated scan history response for authenticated users."""

    items: list[ScanResponse]
    total: int
    limit: int
    offset: int
    stats: dict[str, int] = Field(
        description="Breakdown counts by verdict (Safe, Suspicious, Dangerous).",
    )
