"""
kmerScan Redis Cache Service
O(1) URL lookups with LRU strategy for High-Risk URLs
"""
import hashlib
import json
import logging
from typing import Optional
import redis.asyncio as aioredis

from backend.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

# Cache key prefixes
CACHE_PREFIX_HIGH   = "kmer:high:"
CACHE_PREFIX_SAFE   = "kmer:safe:"
CACHE_PREFIX_RESULT = "kmer:result:"
CACHE_PREFIX_BYPASS = "kmer:bypass:"
BLOOM_KEY           = "kmer:bloom_high_risk"

_redis_client: aioredis.Redis | None = None


def _url_key(url: str) -> str:
    """SHA-256 hash of URL for consistent key sizing."""
    return hashlib.sha256(url.encode()).hexdigest()


async def get_redis() -> aioredis.Redis:
    global _redis_client
    if _redis_client is None:
        _redis_client = await aioredis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
    return _redis_client


async def check_redis_connection() -> bool:
    try:
        r = await get_redis()
        await r.ping()
        return True
    except Exception as e:
        logger.error(f"Redis health check failed: {e}")
        return False


async def cache_threat_result(url: str, result: dict) -> None:
    """Cache a full check result. High-risk gets longer TTL."""
    try:
        r = await get_redis()
        key = CACHE_PREFIX_RESULT + _url_key(url)
        risk_level = result.get("risk_level", 1)

        ttl = (
            settings.redis_high_risk_ttl
            if risk_level == 3
            else settings.redis_cache_ttl
        )
        await r.setex(key, ttl, json.dumps(result))

        # Also add HIGH risk to Bloom-like set for ultra-fast pre-check
        if risk_level == 3:
            url_hash = _url_key(url)
            await r.sadd(BLOOM_KEY, url_hash)
            # No TTL on the bloom set - managed by DB sync

    except Exception as e:
        logger.warning(f"Cache write failed for {url[:50]}: {e}")


async def get_cached_result(url: str) -> Optional[dict]:
    """Retrieve cached result. Returns None on miss."""
    try:
        r = await get_redis()
        key = CACHE_PREFIX_RESULT + _url_key(url)
        data = await r.get(key)
        if data:
            result = json.loads(data)
            result["cached"] = True
            return result
        return None
    except Exception as e:
        logger.warning(f"Cache read failed: {e}")
        return None


async def is_high_risk_in_bloom(url: str) -> bool:
    """
    O(1) Bloom-filter-like check using Redis SET.
    True positive means definitely check DB.
    Used as fast pre-filter before full lookup.
    """
    try:
        r = await get_redis()
        url_hash = _url_key(url)
        return bool(await r.sismember(BLOOM_KEY, url_hash))
    except Exception:
        return False


async def add_bypass_token(token: str, url: str) -> None:
    """Store a bypass token for medium-risk URLs."""
    try:
        r = await get_redis()
        key = CACHE_PREFIX_BYPASS + token
        await r.setex(key, settings.bypass_token_ttl, url)
    except Exception as e:
        logger.warning(f"Bypass token store failed: {e}")


async def validate_bypass_token(token: str, url: str) -> bool:
    """Validate and consume a bypass token (one-time use)."""
    try:
        r = await get_redis()
        key = CACHE_PREFIX_BYPASS + token
        stored_url = await r.get(key)
        if stored_url == url:
            await r.delete(key)  # One-time use
            return True
        return False
    except Exception:
        return False


async def invalidate_url(url: str) -> None:
    """Remove a URL from cache (e.g., after it's added to safe list)."""
    try:
        r = await get_redis()
        key = CACHE_PREFIX_RESULT + _url_key(url)
        await r.delete(key)
        url_hash = _url_key(url)
        await r.srem(BLOOM_KEY, url_hash)
    except Exception as e:
        logger.warning(f"Cache invalidation failed: {e}")


async def close_redis() -> None:
    global _redis_client
    if _redis_client:
        await _redis_client.aclose()
        _redis_client = None
        logger.info("Redis connection closed")
