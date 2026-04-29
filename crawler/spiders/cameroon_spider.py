"""
kmerScan Crawler — Cameroonian Threat Hunter
Scrapy spider targeting public Cameroon-centric directories
and Facebook-linked web previews
"""
import hashlib
import re
from datetime import datetime, timezone
from typing import Generator
from urllib.parse import urljoin, urlparse

import scrapy
from scrapy import Spider, Request
from scrapy.http import Response


# Seed URLs: Cameroonian public directories, job boards, Facebook previews
SEED_URLS = [
    # Cameroonian news & directories
    "https://www.camer.be/",
    "https://www.237actu.com/",
    "https://www.camerounweb.com/",
    "https://www.cameroon24.net/",
    "https://www.journalducameroun.com/",
    # Job/recruitment sites where fake concours appear
    "https://www.emploi.cm/offres-emploi",
    "https://www.jumia.cm/",
    # Facebook public pages that link to scam sites
    "https://www.facebook.com/public/recrutement-cameroun",
    "https://www.facebook.com/public/concours-cameroun",
    "https://www.facebook.com/public/mtn-cameroun-promo",
    # Google search results for known scam terms
    "https://www.google.cm/search?q=concours+gendarmerie+cameroun+2024",
    "https://www.google.cm/search?q=recrutement+police+cameroun+2024",
    "https://www.google.cm/search?q=mtn+promo+bonus+cameroun",
    "https://www.google.cm/search?q=mobile+money+cameroun+offre",
]

# Facebook link preview endpoints to check
FB_PREVIEW_DOMAINS = [
    "l.facebook.com",
    "lm.facebook.com",
    "out.facebook.com",
]

# Patterns that indicate a potentially suspicious page
THREAT_INDICATORS = [
    r"\bconcours\s+(?:gendarmerie|police|armée|enam|enis)\b",
    r"\brecrutement\s+(?:officiel|urgent|2024|2025)\b",
    r"\bmtn\s+(?:promo|bonus|offre|cadeau)\s+(?:gratuit|spécial)\b",
    r"\borange\s+(?:promo|bonus|offre)\s+(?:gratuit|spécial)\b",
    r"\bmobile\s*money\s+(?:code|pin|secret)\b",
    r"\benvoi(?:er)?\s+(?:XAF|fcfa|argent)\s+(?:gratuit|bonus)\b",
    r"\binvestissement\s+garanti\s+\d+%\b",
]

_COMPILED_INDICATORS = [
    re.compile(p, re.IGNORECASE | re.UNICODE)
    for p in THREAT_INDICATORS
]


class CameroonThreatSpider(Spider):
    name = "cameroon_threat_hunter"
    allowed_domains = []  # Will be dynamically populated
    custom_settings = {
        "ROBOTSTXT_OBEY": True,
        "DOWNLOAD_DELAY": 2.0,          # Respectful crawling
        "RANDOMIZE_DOWNLOAD_DELAY": True,
        "CONCURRENT_REQUESTS": 4,
        "CONCURRENT_REQUESTS_PER_DOMAIN": 1,
        "DEPTH_LIMIT": 3,
        "CLOSESPIDER_PAGECOUNT": 500,   # Cap crawl size
        "DEFAULT_REQUEST_HEADERS": {
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "fr-CM,fr;q=0.9,en;q=0.8",
            "User-Agent": "kmerScanBot/1.0 (+https://kmerscan.cm/bot)",
        },
        "ITEM_PIPELINES": {
            "pipelines.ThreatPipeline": 300,
        },
        "FEEDS": {
            "crawler/output/threats_%(time)s.jsonl": {
                "format": "jsonlines",
                "encoding": "utf8",
            }
        },
    }

    def start_requests(self) -> Generator[Request, None, None]:
        for url in SEED_URLS:
            yield Request(url, callback=self.parse, errback=self.errback)

    def parse(self, response: Response) -> Generator:
        """Parse page, check for threat indicators, extract links."""
        # Skip non-HTML responses (PDFs, images, etc)
        content_type = response.headers.get("Content-Type", b"").decode("utf-8", errors="ignore")
        if "text/html" not in content_type:
            return
        url = response.url
        text_content = response.css(
            "body *::text, meta[name='description']::attr(content)"
        ).getall()
        full_text = " ".join(text_content).strip()

        # Check page content for threat indicators
        indicators_found = []
        for pattern in _COMPILED_INDICATORS:
            if pattern.search(full_text):
                indicators_found.append(pattern.pattern)

        # Lower threshold - yield if ANY indicator found
        if len(indicators_found) >= 1:
            yield {
                "url": url,
                "domain": urlparse(url).netloc,
                "indicators": indicators_found,
                "indicator_count": len(indicators_found),
                "title": response.css("title::text").get(""),
                "crawled_at": datetime.now(timezone.utc).isoformat(),
                "url_hash": hashlib.sha256(url.encode()).hexdigest(),
                "source": "crawler",
            }

        # Follow links that match suspicious patterns
        for href in response.css("a::attr(href)").getall():
            absolute_url = urljoin(url, href)
            if self._should_follow(absolute_url):
                yield response.follow(absolute_url, callback=self.parse)

        # Detect and follow Facebook link redirects
        for href in response.css("a::attr(href)").getall():
            if any(fb in href for fb in FB_PREVIEW_DOMAINS):
                target = self._extract_fb_target(href)
                if target:
                    yield Request(
                        target,
                        callback=self.parse_external_link,
                        meta={"source_url": url},
                    )

    def parse_external_link(self, response: Response) -> Generator:
        """Check external links from Facebook previews."""
        source = response.meta.get("source_url", "")
        url = response.url
        domain = urlparse(url).netloc

        # Flag suspicious TLDs immediately
        suspicious_tlds = {".top", ".xyz", ".tk", ".ml", ".ga", ".cf"}
        is_suspicious = any(domain.endswith(tld) for tld in suspicious_tlds)

        if is_suspicious:
            yield {
                "url": url,
                "domain": domain,
                "indicators": ["suspicious_tld", "facebook_linked"],
                "indicator_count": 2,
                "title": response.css("title::text").get(""),
                "crawled_at": datetime.now(timezone.utc).isoformat(),
                "url_hash": hashlib.sha256(url.encode()).hexdigest(),
                "source": "facebook_preview",
                "source_url": source,
            }

    def errback(self, failure):
        self.logger.warning(f"Request failed: {failure.request.url} — {failure.value}")

    def _should_follow(self, url: str) -> bool:
        """Determine if a URL should be crawled."""
        parsed = urlparse(url.lower())
        if parsed.scheme not in ("http", "https"):
            return False
        if any(parsed.netloc.endswith(d) for d in [
            "facebook.com", "twitter.com", "instagram.com",
            "youtube.com", "tiktok.com",
        ]):
            return False
        return True

    def _extract_fb_target(self, url: str) -> str | None:
        """Extract the actual destination URL from a Facebook redirect."""
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        # l.facebook.com uses 'u' parameter
        target_list = params.get("u", params.get("href", []))
        if target_list:
            return urllib.parse.unquote(target_list[0])
        return None
