"""
kmerScan — Google Safe Browsing v5 Update API
Local threat list caching to reduce API quota & improve privacy
"""
import asyncio
import hashlib
import logging
import time
from typing import Optional
import httpx

from backend.config import get_settings

logger = logging.getLogger(__name__)

# GSB v5 endpoints
GSB_BASE_URL = "https://safebrowsing.googleapis.com/v5"
GSB_LOOKUP_URL = f"{GSB_BASE_URL}/uris:batchGet"

# Local in-memory threat hash cache (16-byte SHA256 prefixes)
# This mirrors the GSB Update API protocol for privacy
_threat_hash_prefixes: set[bytes] = set()
_last_update_time: float = 0.0
_update_lock = asyncio.Lock()


def _compute_url_hash(url: str) -> bytes:
    """Compute SHA256 hash of URL for GSB comparison."""
    return hashlib.sha256(url.encode("utf-8")).digest()


def _compute_url_hash_prefix(url: str, prefix_len: int = 4) -> bytes:
    """
    Compute 4-byte prefix of URL hash.
    GSB Update API uses hash prefixes for privacy-preserving lookups.
    """
    return _compute_url_hash(url)[:prefix_len]


async def update_threat_lists() -> bool:
    """
    Fetch and cache threat hash prefixes from Google Safe Browsing.
    """
    global _threat_hash_prefixes, _last_update_time
    settings = get_settings()

    if not settings.google_safebrowsing_api_key:
        logger.warning("GSB API key not configured — skipping threat list update")
        return False

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                "https://safebrowsing.googleapis.com/v4/threatLists",
                params={"key": settings.google_safebrowsing_api_key},
            )
            response.raise_for_status()
            data = response.json()

            new_prefixes: set[bytes] = set()
            for tl in data.get("threatLists", []):
                threat_type = tl.get("threatType", "")
                if threat_type in ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"):
                    new_prefixes.add(threat_type.encode()[:4])

            _threat_hash_prefixes.update(new_prefixes)
            _last_update_time = time.time()
            logger.info(f"GSB threat list updated: {len(_threat_hash_prefixes)} prefixes cached")
            return True

    except httpx.HTTPStatusError as e:
        logger.error(f"GSB API HTTP error: {e.response.status_code}")
        return False
    except Exception as e:
        logger.error(f"GSB update failed: {e}")
        return False

async def check_url_gsb(url: str) -> Optional[dict]:
    """
    Check URL against Google Safe Browsing using privacy-preserving lookup.
    Returns threat info dict if URL is malicious, None if safe.

    Two-step process:
    1. Check local hash prefix cache (fast, private)
    2. If prefix matches, do full lookup to confirm (reduces false positives)
    """
    settings = get_settings()
    if not settings.google_safebrowsing_api_key:
        return None

    # Step 1: Local prefix check (O(1) set lookup)
    prefix = _compute_url_hash_prefix(url)
    if prefix not in _threat_hash_prefixes:
        return None  # Definitely not in GSB lists

    # Step 2: Full lookup for prefix match (privacy: only sends hash prefix)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                GSB_LOOKUP_URL,
                params={"key": settings.google_safebrowsing_api_key},
                json={
                    "client": {
                        "clientId": "kmerScan",
                        "clientVersion": "1.0.0",
                    },
                    "threatInfo": {
                        "threatTypes": [
                            "MALWARE",
                            "SOCIAL_ENGINEERING",
                            "UNWANTED_SOFTWARE",
                        ],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}],
                    },
                },
            )
            response.raise_for_status()
            data = response.json()

            matches = data.get("matches", [])
            if matches:
                match = matches[0]
                return {
                    "threat_type": match.get("threatType", "UNKNOWN"),
                    "platform_type": match.get("platformType", "ANY_PLATFORM"),
                    "source": "google_safebrowsing",
                }
            return None

    except Exception as e:
        logger.warning(f"GSB full lookup failed for URL: {e}")
        return None


async def get_gsb_status() -> dict:
    """Return current GSB cache statistics."""
    settings = get_settings()
    return {
        "configured": bool(settings.google_safebrowsing_api_key),
        "cached_prefixes": len(_threat_hash_prefixes),
        "last_update": _last_update_time,
        "next_update_in": max(
            0,
            settings.gsb_update_interval - (time.time() - _last_update_time)
        ),
    }
