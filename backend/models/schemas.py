"""
kmerScan Pydantic Schemas
Strict input/output validation for all API endpoints
"""
from datetime import datetime
from typing import Literal, Optional, Any
from pydantic import BaseModel, HttpUrl, field_validator, model_validator
import re


RiskLevel = Literal[1, 2, 3]
RiskLabel = Literal["LOW", "MEDIUM", "HIGH", "SAFE"]

ThreatCategory = Literal[
    "momo_scam",
    "fake_recruitment",
    "phishing",
    "malware",
    "fake_govt",
    "pyramid_scheme",
    "fake_promo",
    "unknown",
]


# ── Request Schemas ──────────────────────────────────────────────────────────

class URLCheckRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if len(v) > 2048:
            raise ValueError("URL exceeds maximum length of 2048 characters")
        if not re.match(r"^https?://", v, re.IGNORECASE):
            raise ValueError("URL must start with http:// or https://")
        # Prevent SSRF - block internal ranges
        blocked_patterns = [
            r"localhost", r"127\.", r"192\.168\.", r"10\.", r"172\.(1[6-9]|2\d|3[01])\."
        ]
        for pat in blocked_patterns:
            if re.search(pat, v, re.IGNORECASE):
                raise ValueError("Internal/private URLs are not allowed")
        return v


class URLReportRequest(BaseModel):
    url: str
    reason: Optional[str] = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return v.strip()[:2048]

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, v: Optional[str]) -> Optional[str]:
        if v:
            return v.strip()[:500]
        return v


class BypassTokenRequest(BaseModel):
    url: str
    token: str

    @field_validator("token")
    @classmethod
    def validate_token(cls, v: str) -> str:
        if not re.match(r"^[a-f0-9]{64}$", v):
            raise ValueError("Invalid bypass token format")
        return v


# ── Response Schemas ─────────────────────────────────────────────────────────

class ThreatDetail(BaseModel):
    category: ThreatCategory
    source: str
    matched_keywords: list[str] = []
    brand_impersonated: Optional[str] = None
    institution_impersonated: Optional[str] = None
    ssl_mismatch: bool = False
    suspicious_tld: bool = False


class URLCheckResponse(BaseModel):
    url: str
    domain: str
    risk_level: RiskLevel
    risk_label: RiskLabel
    threat_detail: ThreatDetail
    bypass_token: Optional[str] = None   # Only for MEDIUM risk
    cached: bool = False
    check_duration_ms: float = 0.0

    model_config = {"from_attributes": True}


class SafeURLResponse(BaseModel):
    url: str
    domain: str
    risk_level: Literal[0] = 0
    risk_label: Literal["SAFE"] = "SAFE"
    cached: bool = False
    check_duration_ms: float = 0.0


class ReportResponse(BaseModel):
    success: bool
    message: str


class HealthResponse(BaseModel):
    status: Literal["healthy", "degraded", "unhealthy"]
    version: str
    db_connected: bool
    redis_connected: bool
    gsb_last_update: Optional[datetime] = None
    uptime_seconds: float
