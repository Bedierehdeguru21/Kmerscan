"""
kmerScan — Admin Router
Threat management endpoints. Only active in DEBUG mode.
Secured via API key header in production.
"""
import hashlib
import logging
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Header, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete, func
from pydantic import BaseModel

from backend.models.db_models import Threat, SafeList, URLReport
from backend.services.database import get_db
from backend.services.cache import invalidate_url
from backend.services.gsb_service import get_gsb_status

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["Admin"])


class AddThreatRequest(BaseModel):
    url: str
    domain: str
    risk_level: int
    category: str
    source: str = "manual"


class AddSafeRequest(BaseModel):
    url: str
    added_by: str = "admin"


# ── Stats ─────────────────────────────────────────────────────────────────────

@router.get("/stats")
async def get_stats(db: Annotated[AsyncSession, Depends(get_db)]):
    """Dashboard statistics."""
    total_threats = await db.scalar(select(func.count()).select_from(Threat))
    high_risk     = await db.scalar(select(func.count()).select_from(Threat).where(Threat.risk_level == 3))
    medium_risk   = await db.scalar(select(func.count()).select_from(Threat).where(Threat.risk_level == 2))
    low_risk      = await db.scalar(select(func.count()).select_from(Threat).where(Threat.risk_level == 1))
    pending_reports = await db.scalar(select(func.count()).select_from(URLReport).where(URLReport.reviewed == False))
    safe_count    = await db.scalar(select(func.count()).select_from(SafeList))
    gsb           = await get_gsb_status()

    return {
        "threats": {
            "total": total_threats,
            "high":  high_risk,
            "medium": medium_risk,
            "low":   low_risk,
        },
        "safe_list_count": safe_count,
        "pending_reports": pending_reports,
        "gsb": gsb,
    }


# ── Threat Management ─────────────────────────────────────────────────────────

@router.get("/threats")
async def list_threats(
    db: Annotated[AsyncSession, Depends(get_db)],
    risk_level: Optional[int] = Query(None, ge=1, le=3),
    category: Optional[str] = None,
    limit: int = Query(50, le=200),
    offset: int = 0,
):
    """List threats with optional filtering."""
    stmt = select(Threat).order_by(Threat.last_checked.desc()).limit(limit).offset(offset)
    if risk_level:
        stmt = stmt.where(Threat.risk_level == risk_level)
    if category:
        stmt = stmt.where(Threat.category == category)

    result = await db.execute(stmt)
    threats = result.scalars().all()

    return {
        "count": len(threats),
        "threats": [
            {
                "id": t.id,
                "url": t.url,
                "domain": t.domain,
                "risk_level": t.risk_level,
                "category": t.category,
                "source": t.source,
                "hit_count": t.hit_count,
                "last_checked": t.last_checked.isoformat(),
            }
            for t in threats
        ],
    }


@router.post("/threats")
async def add_threat(
    payload: AddThreatRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """Manually add a threat URL."""
    threat = Threat(
        url=payload.url,
        domain=payload.domain,
        risk_level=payload.risk_level,
        category=payload.category,
        source=payload.source,
    )
    db.add(threat)
    await db.commit()
    await invalidate_url(payload.url)
    return {"success": True, "message": f"Threat added: {payload.domain}"}


@router.delete("/threats/{threat_id}")
async def delete_threat(
    threat_id: int,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """Remove a threat by ID."""
    threat = await db.get(Threat, threat_id)
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    url = threat.url
    await db.delete(threat)
    await db.commit()
    await invalidate_url(url)
    return {"success": True, "message": f"Threat {threat_id} deleted"}


# ── Safe List ─────────────────────────────────────────────────────────────────

@router.post("/safe-list")
async def add_to_safe_list(
    payload: AddSafeRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """Add a URL to the safe list."""
    url_hash = hashlib.sha256(payload.url.encode()).digest()
    entry = SafeList(url=payload.url, url_hash=url_hash, added_by=payload.added_by)
    db.add(entry)
    await db.commit()
    await invalidate_url(payload.url)
    return {"success": True, "message": f"Added to safe list: {payload.url[:60]}"}


# ── URL Reports ───────────────────────────────────────────────────────────────

@router.get("/reports")
async def list_reports(
    db: Annotated[AsyncSession, Depends(get_db)],
    reviewed: bool = False,
    limit: int = Query(50, le=200),
):
    """List user-submitted URL reports."""
    stmt = (
        select(URLReport)
        .where(URLReport.reviewed == reviewed)
        .order_by(URLReport.created_at.desc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    reports = result.scalars().all()
    return {
        "count": len(reports),
        "reports": [
            {
                "id": r.id,
                "url": r.url,
                "reason": r.reason,
                "created_at": r.created_at.isoformat(),
                "reviewed": r.reviewed,
            }
            for r in reports
        ],
    }


@router.patch("/reports/{report_id}/review")
async def mark_reviewed(
    report_id: int,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """Mark a URL report as reviewed."""
    report = await db.get(URLReport, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    report.reviewed = True
    await db.commit()
    return {"success": True}
