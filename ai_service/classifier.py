"""
kmerScan AI Service
URL Classification using lexical features + DistilBERT / Logistic Regression
Serialized via Joblib for fast inference
"""
import math
import re
import logging
import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import numpy as np

logger = logging.getLogger(__name__)

# ── Feature Extraction ────────────────────────────────────────────────────────

BRAND_KEYWORDS = [
    "mtn", "orange", "camtel", "nextel", "enam", "gendarmerie",
    "police", "gouvernement", "presidence", "minfopra", "momo",
    "paypal", "amazon", "facebook", "google", "whatsapp",
]

SCAM_KEYWORDS = [
    "concours", "recrutement", "bonus", "promo", "gratuit", "gagner",
    "inscription", "dossier", "urgent", "offre", "verification",
    "confirmer", "suspendu", "mobile-money", "transfert",
]

SUSPICIOUS_TLDS = {
    ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".link", ".live", ".online", ".site",
}


@dataclass
class URLFeatures:
    # Structural
    url_length: int
    domain_length: int
    path_length: int
    subdomain_count: int
    num_dots: int
    num_hyphens: int
    num_digits: int
    num_special_chars: int

    # Content
    entropy: float
    brand_keyword_count: int
    scam_keyword_count: int
    has_suspicious_tld: bool
    has_ip_address: bool
    has_port: bool
    has_at_symbol: bool
    https: bool
    path_depth: int

    def to_vector(self) -> list[float]:
        return [
            self.url_length / 200.0,
            self.domain_length / 50.0,
            self.path_length / 100.0,
            min(self.subdomain_count / 5.0, 1.0),
            min(self.num_dots / 10.0, 1.0),
            min(self.num_hyphens / 10.0, 1.0),
            min(self.num_digits / 20.0, 1.0),
            min(self.num_special_chars / 20.0, 1.0),
            self.entropy / 6.0,
            min(self.brand_keyword_count / 5.0, 1.0),
            min(self.scam_keyword_count / 10.0, 1.0),
            float(self.has_suspicious_tld),
            float(self.has_ip_address),
            float(self.has_port),
            float(self.has_at_symbol),
            float(self.https),
            min(self.path_depth / 5.0, 1.0),
        ]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def extract_features(url: str) -> URLFeatures:
    url_lower = url.lower()
    parsed = urlparse(url_lower)
    domain = parsed.netloc or ""
    path = parsed.path or ""

    # Remove www.
    clean_domain = re.sub(r"^www\.", "", domain)
    parts = clean_domain.split(".")
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else clean_domain
    subdomains = parts[:-2] if len(parts) > 2 else []

    has_tld = any(url_lower.endswith(tld) or f"{tld}/" in url_lower
                  for tld in SUSPICIOUS_TLDS)

    return URLFeatures(
        url_length=len(url),
        domain_length=len(clean_domain),
        path_length=len(path),
        subdomain_count=len(subdomains),
        num_dots=url_lower.count("."),
        num_hyphens=url_lower.count("-"),
        num_digits=sum(c.isdigit() for c in url_lower),
        num_special_chars=sum(c in "!@#$%^&*()+=[]{}|;,<>?" for c in url_lower),
        entropy=_shannon_entropy(url_lower),
        brand_keyword_count=sum(kw in url_lower for kw in BRAND_KEYWORDS),
        scam_keyword_count=sum(kw in url_lower for kw in SCAM_KEYWORDS),
        has_suspicious_tld=has_tld,
        has_ip_address=bool(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain)),
        has_port=bool(parsed.port),
        has_at_symbol="@" in url_lower,
        https=url_lower.startswith("https://"),
        path_depth=len([p for p in path.split("/") if p]),
    )


# ── Heuristic Classifier (fallback when model not loaded) ────────────────────

def heuristic_classify(features: URLFeatures) -> tuple[int, float]:
    """
    Rule-based classification using extracted features.
    Returns (risk_level: 0-3, confidence: 0.0-1.0)
    """
    score = 0.0

    if features.has_suspicious_tld:
        score += 2.0
    if features.has_ip_address:
        score += 2.5
    if features.has_at_symbol:
        score += 3.0
    if features.brand_keyword_count > 0 and features.has_suspicious_tld:
        score += 3.0
    if features.scam_keyword_count >= 3:
        score += 2.0
    if features.entropy > 4.5:
        score += 1.0
    if features.url_length > 100:
        score += 0.5
    if features.subdomain_count > 3:
        score += 1.0
    if not features.https:
        score += 0.5

    if score >= 6.0:
        return 3, min(score / 10.0, 1.0)
    elif score >= 3.0:
        return 2, min(score / 7.0, 1.0)
    elif score >= 1.0:
        return 1, min(score / 4.0, 1.0)
    return 0, 1.0 - min(score, 1.0)


# ── Model Loader ──────────────────────────────────────────────────────────────

_model = None
_vectorizer = None


def load_model():
    """Load serialized Joblib model if available."""
    global _model, _vectorizer
    model_path = os.environ.get("KMER_MODEL_PATH", "ai_service/models/classifier.joblib")
    vec_path = os.environ.get("KMER_VECTORIZER_PATH", "ai_service/models/vectorizer.joblib")

    if os.path.exists(model_path) and os.path.exists(vec_path):
        try:
            import joblib
            _model = joblib.load(model_path)
            _vectorizer = joblib.load(vec_path)
            logger.info("ML model loaded successfully")
        except Exception as e:
            logger.warning(f"Model load failed, using heuristic: {e}")
    else:
        logger.info("No ML model found — using heuristic classifier")


def classify_url(url: str) -> dict:
    """
    Classify a URL using ML model (if loaded) or heuristic fallback.
    Returns classification result with risk level and confidence.
    """
    features = extract_features(url)
    vec = features.to_vector()

    if _model is not None and _vectorizer is not None:
        try:
            X = np.array(vec).reshape(1, -1)
            risk_level = int(_model.predict(X)[0])
            proba = _model.predict_proba(X)[0]
            confidence = float(max(proba))
            method = "ml_model"
        except Exception as e:
            logger.warning(f"ML inference failed: {e}")
            risk_level, confidence = heuristic_classify(features)
            method = "heuristic_fallback"
    else:
        risk_level, confidence = heuristic_classify(features)
        method = "heuristic"

    return {
        "risk_level": risk_level,
        "confidence": round(confidence, 3),
        "method": method,
        "features": {
            "entropy": features.entropy,
            "brand_keywords": features.brand_keyword_count,
            "scam_keywords": features.scam_keyword_count,
            "suspicious_tld": features.has_suspicious_tld,
        },
    }


# Load model on import
load_model()
