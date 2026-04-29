"""
kmerScan — AI Service FastAPI Sub-Module
Exposes the URL classifier as a REST endpoint.
Can be mounted into the main backend or run standalone.
"""
from fastapi import APIRouter
from pydantic import BaseModel, field_validator
import re

from ai_service.classifier import classify_url, extract_features

router = APIRouter(prefix="/ai", tags=["AI Classifier"])


class AIClassifyRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if not re.match(r"^https?://", v, re.IGNORECASE):
            raise ValueError("URL must start with http:// or https://")
        return v[:2048]


class AIClassifyResponse(BaseModel):
    url: str
    risk_level: int
    risk_label: str
    confidence: float
    method: str
    features: dict


RISK_LABELS = {0: "SAFE", 1: "LOW", 2: "MEDIUM", 3: "HIGH"}


@router.post("/classify", response_model=AIClassifyResponse)
async def classify(payload: AIClassifyRequest):
    """
    Classify a URL using the ML model (or heuristic fallback).
    Returns risk level, confidence, and extracted features.
    """
    result = classify_url(payload.url)
    return AIClassifyResponse(
        url=payload.url,
        risk_level=result["risk_level"],
        risk_label=RISK_LABELS.get(result["risk_level"], "UNKNOWN"),
        confidence=result["confidence"],
        method=result["method"],
        features=result["features"],
    )


@router.post("/features")
async def get_features(payload: AIClassifyRequest):
    """
    Return raw extracted features for a URL (debugging / model analysis).
    """
    feats = extract_features(payload.url)
    return {
        "url": payload.url,
        "features": {
            "url_length": feats.url_length,
            "domain_length": feats.domain_length,
            "path_length": feats.path_length,
            "subdomain_count": feats.subdomain_count,
            "num_dots": feats.num_dots,
            "num_hyphens": feats.num_hyphens,
            "num_digits": feats.num_digits,
            "num_special_chars": feats.num_special_chars,
            "entropy": round(feats.entropy, 4),
            "brand_keyword_count": feats.brand_keyword_count,
            "scam_keyword_count": feats.scam_keyword_count,
            "has_suspicious_tld": feats.has_suspicious_tld,
            "has_ip_address": feats.has_ip_address,
            "has_port": feats.has_port,
            "has_at_symbol": feats.has_at_symbol,
            "https": feats.https,
            "path_depth": feats.path_depth,
        },
        "vector": feats.to_vector(),
    }
