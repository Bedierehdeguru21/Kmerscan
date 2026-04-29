"""
kmerScan — Kmer-Logic Engine
Cameroonian Social Engineering Pattern Detection
"""
import re
import ssl
import hashlib
import math
import logging
import asyncio
from dataclasses import dataclass, field
from urllib.parse import urlparse
from typing import Optional

logger = logging.getLogger(__name__)

# ── Suspicious TLDs ───────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = {
    ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".link", ".live", ".online", ".site", ".icu",
    ".buzz", ".monster", ".rest", ".fun",
}

# ── Cameroonian High-Interest Keyword Groups ──────────────────────────────────
# Each group maps a category to its keyword set + weight
KMER_KEYWORD_GROUPS: dict[str, dict] = {
    "fake_recruitment": {
        "weight": 2.0,
        "keywords": [
            r"\bconcours\b", r"\brecrutement\b", r"\boffre.?d.?emploi\b",
            r"\bgendarmerie\b", r"\bpolice.?nationale\b", r"\barm[eé]e\b",
            r"\benam\b", r"\benis\b", r"\biric\b", r"\bfosa\b", r"\binesys\b",
            r"\bminifop\b", r"\bminfopra\b", r"\bcameroun\b.*\bemploi\b",
            r"\bcandidature\b", r"\bdossier.?inscription\b",
            r"\bfonction.?publique\b", r"\badmission\b.*\b(cm|cameroun)\b",
        ],
    },
    "fake_promo": {
        "weight": 2.5,
        "keywords": [
            r"\bmtn\b.*\b(promo|bonus|gratuit|offre|giga|data)\b",
            r"\borange\b.*\b(promo|bonus|gratuit|offre|giga|data)\b",
            r"\bnextel\b.*\b(promo|bonus)\b",
            r"\bcamtel\b.*\b(promo|offre)\b",
            r"\bbonus\b.*\b(momo|mobile.?money)\b",
            r"\bgagn[ez]\b.*\b(forfait|cr[eé]dit|data)\b",
            r"\brecharge\b.*\bgratuit\b",
            r"\boffre.?limit[eé]e\b",
        ],
    },
    "momo_scam": {
        "weight": 3.0,
        "keywords": [
            r"\bmobile.?money\b", r"\bmomo\b", r"\bexpress.?union\b",
            r"\bom.?cash\b", r"\b237\b.*\b(paiement|virement|transfert)\b",
            r"\benvoi.?d.?argent\b", r"\btransfert\b.*\b(mobile|instant)\b",
            r"\bcode.?secret\b.*\b(mtn|orange|momo)\b",
            r"\bpin\b.*\b(momo|mobile.?money)\b",
            r"\bsolde\b.*\b(momo|mobile)\b",
        ],
    },
    "fake_govt": {
        "weight": 2.0,
        "keywords": [
            r"\bpresidence\b.*\brepublique\b",
            r"\bgouvernement\b.*\bcameroun\b",
            r"\bminist[eè]re\b.*\b(officiel|cameroun)\b",
            r"\bdgre\b", r"\bfeicom\b", r"\bsnh\b.*\boffici",
            r"\bprefecture\b.*\b(officiel|cameroun)\b",
            r"\bavis.?officiel\b",
        ],
    },
    "pyramid_scheme": {
        "weight": 2.0,
        "keywords": [
            r"\binvestissement\b.*\bgaranti\b",
            r"\bgain\b.*\b(rapide|journalier|quotidien)\b",
            r"\bdoublez?\b.*\b(mise|argent|capital)\b",
            r"\bplan\b.*\b(revenus?|retrait)\b",
            r"\bparrainage\b.*\b(bonus|gain)\b",
            r"\btaux.?de.?retour\b",
            r"\bretour.?sur.?investissement\b.*\b(\d{2,3}%)\b",
        ],
    },
    "phishing_generic": {
        "weight": 1.5,
        "keywords": [
            r"\bverif(?:ication|ier)?\b.*\bcompte\b",
            r"\bconfirm(?:ez|ation)?\b.*\b(identit[eé]|compte|mot.?de.?passe)\b",
            r"\bsuspend[eu]\b.*\bcompte\b",
            r"\bconnect(?:ez|ion)?\b.*\b(urgent|imm[eé]diat)\b",
            r"\bmot.?de.?passe\b.*\b(oubli[eé]|r[eé]initialis)\b",
            r"\bclique[rz]\b.*\b(ici|maintenant|lien)\b",
        ],
    },
}

# Flatten for fast matching
_ALL_PATTERNS: list[tuple[str, str, float]] = [
    (category, kw, info["weight"])
    for category, info in KMER_KEYWORD_GROUPS.items()
    for kw in info["keywords"]
]

# Precompile all patterns
_COMPILED_PATTERNS: list[tuple[str, re.Pattern, float]] = [
    (cat, re.compile(kw, re.IGNORECASE), weight)
    for cat, kw, weight in _ALL_PATTERNS
]

# Brand names that should only appear on their real domains
BRAND_DOMAINS: dict[str, list[str]] = {
    "mtn": ["mtn.cm", "mtnmobile.cm"],
    "orange": ["orange.cm", "orange-cameroun.cm"],
    "camtel": ["camtel.cm"],
    "nextel": ["nextelcm.com"],
    "enam": ["enam.cm"],
    "gendarmerie": ["gendarmerie.cm"],
}


@dataclass
class KmerScanResult:
    url: str
    domain: str
    risk_level: int                        # 1=Low, 2=Medium, 3=High
    risk_label: str                        # LOW, MEDIUM, HIGH, SAFE
    category: str
    matched_keywords: list[str] = field(default_factory=list)
    brand_impersonated: Optional[str] = None
    institution_impersonated: Optional[str] = None
    ssl_mismatch: bool = False
    suspicious_tld: bool = False
    keyword_score: float = 0.0
    url_entropy: float = 0.0


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url.lower())
        domain = parsed.netloc or parsed.path
        # Remove www. prefix
        return re.sub(r"^www\.", "", domain)
    except Exception:
        return url[:100]


def _has_suspicious_tld(domain: str) -> bool:
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            return True
    return False


def _detect_brand_impersonation(domain: str, url: str) -> Optional[str]:
    """
    Check if a brand name appears in the URL but doesn't belong to
    the brand's legitimate domain.
    """
    url_lower = url.lower()
    for brand, legit_domains in BRAND_DOMAINS.items():
        if brand in url_lower:
            is_legit = any(domain.endswith(ld) for ld in legit_domains)
            if not is_legit:
                return brand
    return None


async def _check_ssl(domain: str) -> bool:
    """
    Quick SSL certificate validation.
    Returns True if there's a mismatch/invalid cert.
    """
    try:
        ctx = ssl.create_default_context()
        loop = asyncio.get_event_loop()

        def _do_check():
            import socket
            try:
                conn = ctx.wrap_socket(
                    socket.socket(socket.AF_INET),
                    server_hostname=domain
                )
                conn.settimeout(3)
                conn.connect((domain, 443))
                conn.close()
                return False  # Valid cert
            except ssl.SSLError:
                return True   # Mismatch/invalid
            except Exception:
                return False  # Can't connect = not our problem

        return await asyncio.wait_for(
            loop.run_in_executor(None, _do_check), timeout=3.0
        )
    except asyncio.TimeoutError:
        return False
    except Exception:
        return False


def scan_url_sync(url: str) -> KmerScanResult:
    """
    Synchronous kmer scan — runs the full pattern match pipeline.
    Called from the async scan after DB/cache checks.
    """
    domain = _extract_domain(url)
    url_lower = url.lower()

    # Compute entropy of the subdomain/path for randomness detection
    path_part = url_lower.replace("https://", "").replace("http://", "")
    entropy = _shannon_entropy(path_part)

    # Run all kmer patterns
    matched: list[str] = []
    category_scores: dict[str, float] = {}
    total_score = 0.0

    for cat, pattern, weight in _COMPILED_PATTERNS:
        if pattern.search(url_lower):
            matched.append(pattern.pattern)
            category_scores[cat] = category_scores.get(cat, 0) + weight
            total_score += weight

    # Determine primary category
    primary_category = (
        max(category_scores, key=lambda k: category_scores[k])
        if category_scores
        else "unknown"
    )

    # Check brand impersonation
    brand = _detect_brand_impersonation(domain, url)

    # Check suspicious TLD
    sus_tld = _has_suspicious_tld(domain)

    # ── Risk Scoring Logic ────────────────────────────────────────────────────
    # HIGH: Score ≥ 6 OR brand impersonation + any score
    # MEDIUM: Score > 3 OR score ≥ 2 with suspicious TLD
    # LOW: Any suspicious TLD or entropy > 4.5

    if total_score >= 6.0 or (brand and total_score >= 1.0):
        risk_level = 3
        risk_label = "HIGH"
    elif total_score > 3.0 or (total_score >= 2.0 and sus_tld):
        risk_level = 2
        risk_label = "MEDIUM"
    elif sus_tld or entropy > 4.5 or total_score >= 1.0:
        risk_level = 1
        risk_label = "LOW"
    else:
        risk_level = 0
        risk_label = "SAFE"

    return KmerScanResult(
        url=url,
        domain=domain,
        risk_level=risk_level,
        risk_label=risk_label,
        category=primary_category,
        matched_keywords=matched[:10],  # Cap at 10 for response size
        brand_impersonated=brand,
        suspicious_tld=sus_tld,
        keyword_score=round(total_score, 2),
        url_entropy=round(entropy, 3),
    )


async def scan_url(url: str, check_ssl: bool = False) -> KmerScanResult:
    """
    Full async kmer scan pipeline.
    SSL check is optional (adds latency) — only for LOW risk candidates.
    """
    result = scan_url_sync(url)

    if check_ssl and result.risk_level <= 1:
        result.ssl_mismatch = await _check_ssl(result.domain)
        if result.ssl_mismatch and result.risk_level == 0:
            result.risk_level = 1
            result.risk_label = "LOW"

    return result
