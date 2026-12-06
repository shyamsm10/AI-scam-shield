"""Scan orchestration service combining caching, SSRF fetch, heuristics, AI, and storage."""

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any, cast

import httpx
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.redis import RedisService
from app.models.scan import ScanRecord
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import (
    InputType,
    RedFlag,
    ScanHistoryListResponse,
    ScanResponse,
    VerdictType,
)
from app.services.ai_analyzer import AIAnalyzerService
from app.services.heuristic_engine import (
    analyze_text_heuristics,
    analyze_url_heuristics,
    build_heuristic_assessment,
    validate_and_sanitize_image,
)
from app.services.ssrf_fetcher import FetchedPageData, SSRFBlockedError, fetch_url_safely


class ScanService:
    """Coordinates text, URL, and screenshot scam analyses."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        redis_service: RedisService,
        settings: Settings,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._session = session
        self._repo = ScanRepository(session)
        self._redis = redis_service
        self._settings = settings
        self._ai = AIAnalyzerService(settings)
        self._transport = http_transport

    async def scan_text(
        self,
        *,
        content: str,
        context: str | None,
        user_id: uuid.UUID | None,
    ) -> ScanResponse:
        """Analyze suspicious text, email, SMS, or offer content."""
        normalized = content.strip()
        input_hash = hashlib.sha256(f"text:{context or ''}:{normalized}".encode()).hexdigest()
        preview = " ".join(normalized.split())[:200]

        cached = await self._redis.get_cached_scan(input_hash)
        if cached is not None:
            return await self._finalize_scan(
                user_id=user_id,
                input_type="text",
                input_preview=preview,
                input_hash=input_hash,
                payload=cached,
                cached=True,
            )

        score, flags, signals = analyze_text_heuristics(normalized, context)
        heuristic = build_heuristic_assessment(
            input_type="text",
            score=score,
            flags=flags,
            signals=signals,
        )
        result, analysis_mode = await self._ai.analyze(
            input_type="text",
            raw_content=f"Context: {context or 'unspecified'}\n\n{normalized}",
            heuristic=heuristic,
        )

        cache_payload = {
            **result.model_dump(),
            "analysis_mode": analysis_mode,
        }
        await self._redis.set_cached_scan(
            input_hash,
            cache_payload,
            self._settings.scan_cache_ttl_seconds,
        )

        return await self._finalize_scan(
            user_id=user_id,
            input_type="text",
            input_preview=preview,
            input_hash=input_hash,
            payload=cache_payload,
            cached=False,
        )

    async def scan_url(
        self,
        *,
        url: str,
        user_id: uuid.UUID | None,
    ) -> ScanResponse:
        """Inspect a URL via the SSRF-hardened fetcher and analyze URL + page signals."""
        normalized_url = url.strip()
        input_hash = hashlib.sha256(f"url:{normalized_url}".encode()).hexdigest()
        preview = normalized_url[:240]

        cached = await self._redis.get_cached_scan(input_hash)
        if cached is not None:
            return await self._finalize_scan(
                user_id=user_id,
                input_type="url",
                input_preview=preview,
                input_hash=input_hash,
                payload=cached,
                cached=True,
            )

        page_data: FetchedPageData | None = None
        fetch_note: str | None = None
        try:
            page_data = await fetch_url_safely(
                normalized_url,
                self._settings,
                transport=self._transport,
            )
            if page_data.fetch_error:
                fetch_note = page_data.fetch_error
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"URL rejected by SSRF security policy: {exc}",
            ) from exc

        score, flags, signals = analyze_url_heuristics(normalized_url, page_data)
        if fetch_note:
            signals["fetch_note"] = fetch_note

        heuristic = build_heuristic_assessment(
            input_type="url",
            score=score,
            flags=flags,
            signals=signals,
        )

        ai_payload_text = (
            f"Target URL: {normalized_url}\n"
            f"Page Title: {page_data.title if page_data else 'N/A'}\n"
            f"Visible Text Excerpt: {page_data.text_excerpt if page_data else 'Unavailable'}\n"
            f"Forms Count: {len(page_data.forms) if page_data else 0}\n"
            f"Links Sample: {page_data.links[:10] if page_data else []}"
        )

        result, analysis_mode = await self._ai.analyze(
            input_type="url",
            raw_content=ai_payload_text,
            heuristic=heuristic,
        )

        cache_payload = {
            **result.model_dump(),
            "analysis_mode": analysis_mode,
        }
        await self._redis.set_cached_scan(
            input_hash,
            cache_payload,
            self._settings.scan_cache_ttl_seconds,
        )

        return await self._finalize_scan(
            user_id=user_id,
            input_type="url",
            input_preview=preview,
            input_hash=input_hash,
            payload=cache_payload,
            cached=False,
        )

    async def scan_image(
        self,
        *,
        filename: str,
        raw_bytes: bytes,
        notes: str | None,
        user_id: uuid.UUID | None,
    ) -> ScanResponse:
        """Validate, sanitize, and analyze an uploaded screenshot or image."""
        try:
            sanitized = validate_and_sanitize_image(
                raw_bytes,
                max_bytes=self._settings.max_image_bytes,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        input_hash = hashlib.sha256(
            b"image:" + sanitized.clean_bytes + (notes or "").encode("utf-8")
        ).hexdigest()
        safe_filename = (
            "".join(ch for ch in filename if ch.isalnum() or ch in "._- ")[:80] or "screenshot"
        )
        preview = (
            f"{safe_filename} ({sanitized.width}x{sanitized.height} {sanitized.original_format})"
        )

        # Run heuristic checks on user-supplied screenshot notes & filename
        combined_text = f"{safe_filename}\n{notes or ''}".strip()
        score, flags, text_signals = analyze_text_heuristics(combined_text)

        if sanitized.had_exif:
            flags.append(
                RedFlag(
                    category="metadata_stripped",
                    title="EXIF Metadata Stripped for Privacy",
                    explanation="Embedded EXIF metadata was detected in the uploaded image and automatically stripped prior to analysis.",
                    severity="low",
                    evidence=sanitized.original_format,
                )
            )

        if not notes and score == 0 and self._ai._select_provider() == "heuristic":
            # Provide helpful guidance when running offline heuristic mode on image-only uploads
            score = 22
            flags.append(
                RedFlag(
                    category="manual_screenshot_review",
                    title="Visual Verification Recommended (Heuristic Mode)",
                    explanation="Offline heuristic mode analyzed image integrity and metadata. Add any visible URL or text from the screenshot—or configure a multimodal LLM key—for deep OCR/visual phishing inspection.",
                    severity="low",
                    evidence=f"{sanitized.width}x{sanitized.height} {sanitized.original_format}",
                )
            )

        signals: dict[str, Any] = {
            "image_width": sanitized.width,
            "image_height": sanitized.height,
            "original_format": sanitized.original_format,
            "sanitized_mime": sanitized.mime_type,
            "exif_stripped": sanitized.had_exif,
            "sanitized_size_bytes": len(sanitized.clean_bytes),
            **text_signals,
        }

        heuristic = build_heuristic_assessment(
            input_type="image",
            score=score,
            flags=flags,
            signals=signals,
        )

        result, analysis_mode = await self._ai.analyze(
            input_type="image",
            raw_content=f"Uploaded screenshot filename: {safe_filename}\nUser notes: {notes or 'None provided'}",
            heuristic=heuristic,
            image_bytes=sanitized.clean_bytes,
            image_mime=sanitized.mime_type,
        )

        payload = {
            **result.model_dump(),
            "analysis_mode": analysis_mode,
        }

        return await self._finalize_scan(
            user_id=user_id,
            input_type="image",
            input_preview=preview,
            input_hash=input_hash,
            payload=payload,
            cached=False,
        )

    async def get_history(
        self,
        *,
        user_id: uuid.UUID,
        verdict: str | None = None,
        input_type: str | None = None,
        search: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> ScanHistoryListResponse:
        """Return paginated scan history and verdict statistics for an authenticated user."""
        records, total, stats = await self._repo.list_for_user(
            user_id,
            verdict=verdict,
            input_type=input_type,
            search=search,
            limit=limit,
            offset=offset,
        )
        return ScanHistoryListResponse(
            items=[self._to_response(r, cached=False) for r in records],
            total=total,
            limit=limit,
            offset=offset,
            stats=stats,
        )

    async def get_scan_detail(
        self,
        *,
        scan_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> ScanResponse:
        """Fetch a single scan belonging to the authenticated user."""
        record = await self._repo.get_by_id_for_user(scan_id, user_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan record not found.",
            )
        return self._to_response(record, cached=False)

    async def delete_scan(
        self,
        *,
        scan_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> None:
        """Delete a scan belonging to the authenticated user."""
        deleted = await self._repo.delete_for_user(scan_id, user_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan record not found.",
            )

    async def _finalize_scan(
        self,
        *,
        user_id: uuid.UUID | None,
        input_type: str,
        input_preview: str,
        input_hash: str,
        payload: dict[str, Any],
        cached: bool,
    ) -> ScanResponse:
        """Persist scan when authenticated; return transient response for public quick checks."""
        if user_id is not None:
            record = await self._repo.create(
                user_id=user_id,
                input_type=input_type,
                input_preview=input_preview,
                input_hash=input_hash,
                verdict=str(payload["verdict"]),
                confidence_score=int(payload["confidence_score"]),
                summary=str(payload["summary"]),
                red_flags=list(payload.get("red_flags", [])),
                next_steps=list(payload.get("next_steps", [])),
                technical_signals=dict(payload.get("technical_signals", {})),
                analysis_mode=str(payload["analysis_mode"]),
            )
            return self._to_response(record, cached=cached)

        return ScanResponse(
            id=uuid.uuid4(),
            input_type=cast(InputType, input_type),
            input_preview=input_preview,
            verdict=payload["verdict"],
            confidence_score=int(payload["confidence_score"]),
            summary=str(payload["summary"]),
            red_flags=[RedFlag.model_validate(f) for f in payload.get("red_flags", [])],
            next_steps=list(payload.get("next_steps", [])),
            technical_signals=dict(payload.get("technical_signals", {})),
            analysis_mode=str(payload["analysis_mode"]),
            cached=cached,
            created_at=datetime.now(UTC),
        )

    @staticmethod
    def _to_response(record: ScanRecord, *, cached: bool) -> ScanResponse:
        return ScanResponse(
            id=record.id,
            input_type=cast(InputType, record.input_type),
            input_preview=record.input_preview,
            verdict=cast(VerdictType, record.verdict),
            confidence_score=record.confidence_score,
            summary=record.summary,
            red_flags=[RedFlag.model_validate(f) for f in record.red_flags],
            next_steps=list(record.next_steps),
            technical_signals=dict(record.technical_signals),
            analysis_mode=record.analysis_mode,
            cached=cached,
            created_at=record.created_at,
        )
