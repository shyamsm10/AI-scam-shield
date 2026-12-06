"""Redis client lifecycle, atomic rate limiting, brute-force lockout, and scan cache."""

import json
import logging
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a Redis rate-limit check."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int


class _InMemoryStore:
    """Zero-dependency per-process fallback used in dev or before Redis is attached."""

    def __init__(self) -> None:
        self._rate_windows: dict[str, list[float]] = defaultdict(list)
        self._failures: dict[str, tuple[int, float]] = {}
        self._lockouts: dict[str, float] = {}
        self._cache: dict[str, tuple[str, float]] = {}

    def check_rate_limit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.time()
        cutoff = now - window_seconds
        entries = [ts for ts in self._rate_windows[key] if ts > cutoff]
        self._rate_windows[key] = entries

        if len(entries) >= limit:
            reset_after = max(1, int((entries[0] + window_seconds) - now) + 1)
            return RateLimitResult(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_seconds=reset_after,
            )

        entries.append(now)
        remaining = max(0, limit - len(entries))
        return RateLimitResult(
            allowed=True,
            limit=limit,
            remaining=remaining,
            reset_seconds=window_seconds,
        )

    def is_login_locked(self, identifier: str) -> int:
        exp = self._lockouts.get(identifier)
        if exp is None:
            return 0
        remaining = int(exp - time.time())
        if remaining <= 0:
            self._lockouts.pop(identifier, None)
            return 0
        return remaining

    def record_failed_login(
        self, identifier: str, max_attempts: int, lockout_seconds: int
    ) -> tuple[int, bool]:
        now = time.time()
        count, exp = self._failures.get(identifier, (0, 0.0))
        if exp <= now:
            count = 0
        count += 1
        self._failures[identifier] = (count, now + lockout_seconds)
        if count >= max_attempts:
            self._lockouts[identifier] = now + lockout_seconds
            return count, True
        return count, False

    def clear_failed_logins(self, identifier: str) -> None:
        self._failures.pop(identifier, None)
        self._lockouts.pop(identifier, None)

    def get_cached_scan(self, cache_key: str) -> dict[str, Any] | None:
        item = self._cache.get(cache_key)
        if not item:
            return None
        raw, exp = item
        if exp <= time.time():
            self._cache.pop(cache_key, None)
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def set_cached_scan(self, cache_key: str, payload: dict[str, Any], ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        self._cache[cache_key] = (json.dumps(payload), time.time() + ttl_seconds)


class RedisService:
    """Encapsulates rate limiting, brute-force tracking, and cached scan lookups."""

    def __init__(self, client: Redis | None) -> None:
        self._client = client
        self._fallback = _InMemoryStore()

    @property
    def client(self) -> Redis | None:
        """Return underlying async Redis client when configured."""
        return self._client

    async def ping(self) -> bool:
        """Check Redis connectivity."""
        if self._client is None:
            return False
        try:
            return bool(await self._client.ping())
        except Exception:
            return False

    async def check_rate_limit(
        self,
        key: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        """Enforce a sliding-window rate limit in Redis (with per-instance fallback if unset)."""
        if self._client is None:
            return self._fallback.check_rate_limit(key, limit, window_seconds)

        now = time.time()
        rl_key = f"rl:{key}"
        member = f"{now}:{time.monotonic_ns()}"

        try:
            async with self._client.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(rl_key, 0, now - window_seconds)
                pipe.zcard(rl_key)
                pipe.zrange(rl_key, 0, 0, withscores=True)
                _, current_raw, oldest = await pipe.execute()

            current = int(current_raw)
            if current >= limit:
                reset_after = window_seconds
                if oldest:
                    oldest_score = float(oldest[0][1])
                    reset_after = max(1, int((oldest_score + window_seconds) - now) + 1)
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    reset_seconds=reset_after,
                )

            async with self._client.pipeline(transaction=True) as pipe:
                pipe.zadd(rl_key, {member: now})
                pipe.expire(rl_key, window_seconds)
                await pipe.execute()

            remaining = max(0, limit - (current + 1))
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=remaining,
                reset_seconds=window_seconds,
            )
        except (RedisError, OSError) as exc:
            logger.warning(
                "Redis unavailable during rate limit check (%s); using fallback", type(exc).__name__
            )
            return self._fallback.check_rate_limit(key, limit, window_seconds)

    async def is_login_locked(self, identifier: str) -> int:
        """Return remaining lockout seconds if identifier is locked, else 0."""
        if self._client is None:
            return self._fallback.is_login_locked(identifier)
        try:
            ttl = await self._client.ttl(f"lockout:{identifier}")
            return max(0, int(ttl)) if ttl and ttl > 0 else 0
        except (RedisError, OSError):
            return self._fallback.is_login_locked(identifier)

    async def record_failed_login(
        self,
        identifier: str,
        max_attempts: int,
        lockout_seconds: int,
    ) -> tuple[int, bool]:
        """Increment failed attempts; lock identifier if threshold reached."""
        if self._client is None:
            return self._fallback.record_failed_login(identifier, max_attempts, lockout_seconds)
        try:
            fail_key = f"fail_login:{identifier}"
            attempts = int(await self._client.incr(fail_key))
            if attempts == 1:
                await self._client.expire(fail_key, lockout_seconds)

            if attempts >= max_attempts:
                await self._client.setex(f"lockout:{identifier}", lockout_seconds, "1")
                return attempts, True
            return attempts, False
        except (RedisError, OSError):
            return self._fallback.record_failed_login(identifier, max_attempts, lockout_seconds)

    async def clear_failed_logins(self, identifier: str) -> None:
        """Reset failed attempt and lockout counters on successful login."""
        if self._client is None:
            self._fallback.clear_failed_logins(identifier)
            return
        try:
            await self._client.delete(f"fail_login:{identifier}", f"lockout:{identifier}")
        except (RedisError, OSError):
            self._fallback.clear_failed_logins(identifier)

    async def get_cached_scan(self, cache_key: str) -> dict[str, Any] | None:
        """Fetch a cached scan result by deterministic input hash."""
        if self._client is None:
            return self._fallback.get_cached_scan(cache_key)
        try:
            raw = await self._client.get(f"scan_cache:{cache_key}")
            if not raw:
                return None
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except (RedisError, OSError, json.JSONDecodeError):
            return None

    async def set_cached_scan(
        self,
        cache_key: str,
        payload: dict[str, Any],
        ttl_seconds: int,
    ) -> None:
        """Store a scan result in Redis with TTL."""
        if ttl_seconds <= 0:
            return
        if self._client is None:
            self._fallback.set_cached_scan(cache_key, payload, ttl_seconds)
            return
        try:
            await self._client.setex(
                f"scan_cache:{cache_key}",
                ttl_seconds,
                json.dumps(payload),
            )
        except (RedisError, OSError):
            self._fallback.set_cached_scan(cache_key, payload, ttl_seconds)


def create_redis_client(settings: Settings) -> Redis | None:
    """Create a configured async Redis client, or None when using in-memory fallback."""
    if settings.redis_url.startswith("memory://"):
        return None

    return Redis.from_url(
        settings.redis_url,
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
