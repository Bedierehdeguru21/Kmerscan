"""
kmerScan — Backend Tests
Covers kmer engine, schema validation, and API endpoints
"""
import pytest
from backend.middleware.kmer_engine import scan_url_sync, KmerScanResult
from backend.models.schemas import URLCheckRequest
from pydantic import ValidationError


# ── Kmer Engine Unit Tests ─────────────────────────────────────────────────────

class TestKmerEngine:
    def test_momo_scam_detection(self):
        result = scan_url_sync("http://mobile-money-cameroun.top/pin-secret")
        assert result.risk_level >= 2
        assert result.category in ("momo_scam", "phishing_generic")

    def test_fake_recruitment_high_risk(self):
        result = scan_url_sync(
            "http://concours-gendarmerie-cameroun-officiel.xyz/inscription-2024"
        )
        assert result.risk_level == 3
        assert result.category == "fake_recruitment"

    def test_fake_mtn_promo(self):
        result = scan_url_sync("http://mtn-promo-bonus-gratuit.top")
        assert result.risk_level >= 2
        assert result.brand_impersonated == "mtn"

    def test_legitimate_url_safe(self):
        result = scan_url_sync("https://www.mtn.cm/offres")
        # mtn.cm is a legitimate domain — may still flag brand but low risk
        assert result.risk_level <= 1

    def test_suspicious_tld_flagged(self):
        result = scan_url_sync("http://totally-normal-site.xyz")
        assert result.suspicious_tld is True
        assert result.risk_level >= 1

    def test_high_entropy_flagged(self):
        result = scan_url_sync("http://a8x9k2m7p3q.top/redirect?ref=abc123xyz789")
        assert result.url_entropy > 3.0

    def test_pyramid_scheme_detection(self):
        result = scan_url_sync(
            "http://investissement-garanti-cameroun.xyz/doublez-votre-mise"
        )
        assert result.risk_level >= 2

    def test_google_detected_safe(self):
        result = scan_url_sync("https://www.google.com/search?q=cameroon")
        assert result.risk_level == 0
        assert result.risk_label == "SAFE"


# ── Pydantic Schema Tests ─────────────────────────────────────────────────────

class TestSchemas:
    def test_valid_url_accepted(self):
        req = URLCheckRequest(url="https://example.cm/test")
        assert req.url == "https://example.cm/test"

    def test_url_too_long_rejected(self):
        with pytest.raises(ValidationError):
            URLCheckRequest(url="http://x.com/" + "a" * 2048)

    def test_localhost_blocked(self):
        with pytest.raises(ValidationError):
            URLCheckRequest(url="http://localhost/admin")

    def test_internal_ip_blocked(self):
        with pytest.raises(ValidationError):
            URLCheckRequest(url="http://192.168.1.1/config")

    def test_non_http_rejected(self):
        with pytest.raises(ValidationError):
            URLCheckRequest(url="ftp://files.example.cm")

    def test_url_stripped(self):
        req = URLCheckRequest(url="  https://example.com  ")
        assert req.url == "https://example.com"
