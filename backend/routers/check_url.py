"""
kmerScan — URL Check Router
The core /check-url endpoint — target: <100ms response time

Pipeline:
  1. Validate input (Pydantic)
  2. Redis cache check   → O(1) hit = return immediately
  3. Bloom filter check  → fast high-risk pre-filter
  4. PostgreSQL lookup   → exact URL hash match
  5. Google Safe Browsing → GSB prefix check
  6. Kmer Engine scan    → Cameroonian pattern analysis
  7. Cache result        → prime Redis for next request
"""
import asyncio
import hashlib
import hmac
import logging
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Request, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, text, update

from backend.config import get_settings
from backend.models.schemas import (
    URLCheckRequest, URLCheckResponse, SafeURLResponse,
    URLReportRequest, ReportResponse, BypassTokenRequest,
    ThreatDetail,
)
from backend.models.db_models import Threat, URLReport, SafeList
from backend.services.database import get_db
from backend.services.cache import (
    get_cached_result, cache_threat_result,
    is_high_risk_in_bloom, add_bypass_token, validate_bypass_token,
)
from backend.services.gsb_service import check_url_gsb
from backend.middleware.kmer_engine import scan_url

logger = logging.getLogger(__name__)
settings = get_settings()

router = APIRouter(prefix="/api/v1", tags=["URL Check"])


def _url_hash(url: str) -> bytes:
    return hashlib.sha256(url.encode()).digest()


def _generate_bypass_token(url: str) -> str:
    """Generate a time-bound HMAC bypass token for medium-risk URLs."""
    ts = str(int(time.time()))
    msg = f"{url}:{ts}".encode()
    return hmac.new(settings.secret_key.encode(), msg, hashlib.sha256).hexdigest()


@router.post("/check-url", response_model=URLCheckResponse | SafeURLResponse)
async def check_url(
    request: Request,
    payload: URLCheckRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """
    Check if a URL is safe, suspicious, or malicious.
    Target: <100ms p99 response time.
    """
    t_start = time.perf_counter()
    url = payload.url

    # ── Step 1: Redis cache ──────────────────────────────────────────────────
    cached = await get_cached_result(url)
    if cached:
        cached["check_duration_ms"] = round(
            (time.perf_counter() - t_start) * 1000, 2
        )
        if cached.get("risk_level", 0) == 0:
            return SafeURLResponse(**cached)
        return URLCheckResponse(**cached)

    # ── Step 2: Safe list check ──────────────────────────────────────────────
    url_hash_bytes = _url_hash(url)
    safe_row = await db.execute(
        select(SafeList).where(SafeList.url_hash == url_hash_bytes)
    )
    if safe_row.scalar_one_or_none():
        result = {
            "url": url,
            "domain": url.split("/")[2] if "/" in url[8:] else url,
            "risk_level": 0,
            "risk_label": "SAFE",
            "cached": False,
            "check_duration_ms": round((time.perf_counter() - t_start) * 1000, 2),
        }
        await cache_threat_result(url, result)
        return SafeURLResponse(**result)

    # ── Step 3: Bloom filter pre-check ───────────────────────────────────────
    in_bloom = await is_high_risk_in_bloom(url)

    # ── Step 4: Database exact match ─────────────────────────────────────────
    db_threat = None
    stmt = select(Threat).where(
        text("url_hash = digest(:url, 'sha256')")
    ).params(url=url)
    row = await db.execute(stmt)
    db_threat = row.scalar_one_or_none()

    if db_threat:
        # Increment hit counter async-style (fire and forget)
        asyncio.create_task(_increment_hit_count(db, db_threat.id))

        result = _build_response_from_db(url, db_threat, t_start)
        await cache_threat_result(url, result)

        if db_threat.risk_level == 2:
            token = _generate_bypass_token(url)
            await add_bypass_token(token, url)
            result["bypass_token"] = token

        if db_threat.risk_level == 0:
            return SafeURLResponse(**result)
        return URLCheckResponse(**result)

    # ── Step 5: Google Safe Browsing ─────────────────────────────────────────
    gsb_result = None
    if in_bloom or not db_threat:  # GSB check for unknowns too
        gsb_result = await check_url_gsb(url)

    # ── Step 6: Kmer Engine scan ─────────────────────────────────────────────
    kmer_result = await scan_url(url, check_ssl=(not in_bloom and not gsb_result))

    # ── Step 7: Merge results and determine final risk ────────────────────────
    final_risk = kmer_result.risk_level
    final_category = kmer_result.category
    final_source = "kmer_engine"

    if gsb_result:
        final_risk = 3  # GSB hit → always HIGH
        gsb_type = gsb_result["threat_type"]
        final_category = (
            "phishing" if "SOCIAL" in gsb_type
            else "malware" if "MALWARE" in gsb_type
            else "unknown"
        )
        final_source = "google_safebrowsing"

    threat_detail = ThreatDetail(
        category=final_category,
        source=final_source,
        matched_keywords=kmer_result.matched_keywords,
        brand_impersonated=kmer_result.brand_impersonated,
        ssl_mismatch=kmer_result.ssl_mismatch,
        suspicious_tld=kmer_result.suspicious_tld,
    )

    risk_label = {3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "SAFE"}.get(final_risk, "SAFE")

    duration = round((time.perf_counter() - t_start) * 1000, 2)

    if duration > settings.max_response_time_ms:
        logger.warning(f"Slow response: {duration}ms for {url[:60]}")

    if final_risk == 0:
        result = {
            "url": url,
            "domain": kmer_result.domain,
            "risk_level": 0,
            "risk_label": "SAFE",
            "cached": False,
            "check_duration_ms": duration,
        }
        await cache_threat_result(url, result)
        return SafeURLResponse(**result)

    # Persist new threats to DB for learning
    if final_risk >= 2:
        asyncio.create_task(
            _persist_threat(db, url, kmer_result.domain, final_risk, final_category, final_source)
        )

    response_data = {
        "url": url,
        "domain": kmer_result.domain,
        "risk_level": final_risk,
        "risk_label": risk_label,
        "threat_detail": threat_detail.model_dump(),
        "cached": False,
        "check_duration_ms": duration,
    }

    bypass_token = None
    if final_risk == 2:
        bypass_token = _generate_bypass_token(url)
        await add_bypass_token(bypass_token, url)
        response_data["bypass_token"] = bypass_token

    await cache_threat_result(url, response_data)
    return URLCheckResponse(**response_data)


@router.post("/report-url", response_model=ReportResponse)
async def report_url(
    request: Request,
    payload: URLReportRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """Submit a URL for manual review."""
    client_ip = request.client.host if request.client else None
    report = URLReport(
        url=payload.url,
        reporter_ip=client_ip,
        reason=payload.reason,
    )
    db.add(report)
    await db.commit()
    return ReportResponse(success=True, message="URL submitted for review. Thank you!")


@router.post("/validate-bypass")
async def validate_bypass(payload: BypassTokenRequest):
    """Validate a one-time bypass token for medium-risk URLs."""
    valid = await validate_bypass_token(payload.token, payload.url)
    if not valid:
        raise HTTPException(status_code=403, detail="Invalid or expired bypass token")
    return {"valid": True, "message": "Token accepted — proceed with caution"}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _build_response_from_db(url: str, threat: Threat, t_start: float) -> dict:
    risk_label = {3: "HIGH", 2: "MEDIUM", 1: "LOW"}.get(threat.risk_level, "LOW")
    meta = threat.metadata_ or {}
    return {
        "url": url,
        "domain": threat.domain,
        "risk_level": threat.risk_level,
        "risk_label": risk_label,
        "threat_detail": {
            "category": threat.category,
            "source": threat.source,
            "matched_keywords": [],
            "brand_impersonated": meta.get("brand_impersonated"),
            "institution_impersonated": meta.get("institution_impersonated"),
            "ssl_mismatch": False,
            "suspicious_tld": False,
        },
        "cached": False,
        "check_duration_ms": round((time.perf_counter() - t_start) * 1000, 2),
    }


async def _increment_hit_count(db: AsyncSession, threat_id: int) -> None:
    try:
        async with db.begin():
            await db.execute(
                update(Threat)
                .where(Threat.id == threat_id)
                .values(hit_count=Threat.hit_count + 1)
            )
    except Exception as e:
        logger.debug(f"Hit count increment failed: {e}")


async def _persist_threat(
    db: AsyncSession, url: str, domain: str,
    risk_level: int, category: str, source: str
) -> None:
    try:
        threat = Threat(
            url=url,
            domain=domain,
            risk_level=risk_level,
            category=category,
            source=source,
        )
        db.add(threat)
        await db.commit()
    except Exception as e:
        logger.debug(f"Threat persist failed (likely duplicate): {e}")



