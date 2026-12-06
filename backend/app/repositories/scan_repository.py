"""Repository for ScanRecord persistence, filtering, and user history queries."""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import ScanRecord


class ScanRepository:
    """Typed data access for scam scan records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        user_id: uuid.UUID | None,
        input_type: str,
        input_preview: str,
        input_hash: str,
        verdict: str,
        confidence_score: int,
        summary: str,
        red_flags: list[dict[str, Any]],
        next_steps: list[str],
        technical_signals: dict[str, Any],
        analysis_mode: str,
    ) -> ScanRecord:
        """Persist a completed scam analysis scan."""
        record = ScanRecord(
            user_id=user_id,
            input_type=input_type,
            input_preview=input_preview[:500],
            input_hash=input_hash,
            verdict=verdict,
            confidence_score=confidence_score,
            summary=summary,
            red_flags=red_flags,
            next_steps=next_steps,
            technical_signals=technical_signals,
            analysis_mode=analysis_mode,
        )
        self._session.add(record)
        await self._session.flush()
        await self._session.refresh(record)
        return record

    async def get_by_id_for_user(
        self,
        scan_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> ScanRecord | None:
        """Fetch a specific scan record owned by the given user."""
        stmt = select(ScanRecord).where(
            ScanRecord.id == scan_id,
            ScanRecord.user_id == user_id,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_for_user(
        self,
        user_id: uuid.UUID,
        *,
        verdict: str | None = None,
        input_type: str | None = None,
        search: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[ScanRecord], int, dict[str, int]]:
        """Return paginated scans, total count, and verdict breakdown stats for a user."""
        filters = [ScanRecord.user_id == user_id]
        if verdict:
            filters.append(ScanRecord.verdict == verdict)
        if input_type:
            filters.append(ScanRecord.input_type == input_type)
        if search:
            term = f"%{search.strip()}%"
            filters.append(ScanRecord.input_preview.ilike(term) | ScanRecord.summary.ilike(term))

        count_stmt = select(func.count()).select_from(ScanRecord).where(*filters)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        list_stmt = (
            select(ScanRecord)
            .where(*filters)
            .order_by(ScanRecord.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.execute(list_stmt)).scalars().all())

        # Overall verdict distribution for user's dashboard stats
        stats_stmt = (
            select(ScanRecord.verdict, func.count())
            .where(ScanRecord.user_id == user_id)
            .group_by(ScanRecord.verdict)
        )
        raw_stats = (await self._session.execute(stats_stmt)).all()
        stats = {"Safe": 0, "Suspicious": 0, "Dangerous": 0}
        for v_name, cnt in raw_stats:
            if v_name in stats:
                stats[v_name] = int(cnt)

        return items, total, stats

    async def delete_for_user(self, scan_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        """Delete a scan owned by the user; return True if deleted."""
        record = await self.get_by_id_for_user(scan_id, user_id)
        if record is None:
            return False
        await self._session.delete(record)
        await self._session.flush()
        return True
