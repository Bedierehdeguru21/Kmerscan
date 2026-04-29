"""
kmerScan Crawler Pipeline
Persists discovered threats to PostgreSQL via psycopg2 (sync for Scrapy)
"""
import hashlib
import logging
import psycopg2
from psycopg2.extras import execute_values

logger = logging.getLogger(__name__)

CATEGORY_MAP = {
    "mtn": "fake_promo",
    "orange": "fake_promo",
    "mobile_money": "momo_scam",
    "concours": "fake_recruitment",
    "recrutement": "fake_recruitment",
    "investissement": "pyramid_scheme",
    "facebook_preview": "phishing",
}


def _infer_category(indicators: list[str]) -> str:
    text = " ".join(indicators).lower()
    for key, cat in CATEGORY_MAP.items():
        if key in text:
            return cat
    return "unknown"


def _risk_from_count(count: int) -> int:
    if count >= 4:
        return 3
    elif count >= 2:
        return 2
    return 1


class ThreatPipeline:
    def __init__(self, dsn: str):
        self.dsn = dsn
        self.conn = None
        self.buffer: list[dict] = []
        self.batch_size = 50

    @classmethod
    def from_crawler(cls, crawler):
        dsn = crawler.settings.get(
            "POSTGRES_DSN",
            "host=localhost dbname=kmerscam user=kmeruser password=kmerpass_secure_2024"
        )
        return cls(dsn)

    def open_spider(self, spider):
        try:
            self.conn = psycopg2.connect(self.dsn)
            self.conn.autocommit = False
            logger.info("Crawler pipeline connected to PostgreSQL")
        except Exception as e:
            logger.error(f"DB connection failed: {e}")
            self.conn = None

    def close_spider(self, spider):
        if self.buffer:
            self._flush_buffer()
        if self.conn:
            self.conn.close()

    def process_item(self, item: dict, spider):
        self.buffer.append(item)
        if len(self.buffer) >= self.batch_size:
            self._flush_buffer()
        return item

    def _flush_buffer(self):
        if not self.conn or not self.buffer:
            return

        rows = []
        for item in self.buffer:
            url = item.get("url", "")
            rows.append((
                url,
                item.get("domain", ""),
                _risk_from_count(item.get("indicator_count", 1)),
                _infer_category(item.get("indicators", [])),
                item.get("source", "crawler"),
            ))

        try:
            with self.conn.cursor() as cur:
                execute_values(
                    cur,
                    """
                    INSERT INTO threats (url, domain, risk_level, category, source)
                    VALUES %s
                    ON CONFLICT (url_hash) DO UPDATE SET
                        hit_count = threats.hit_count + 1,
                        last_checked = NOW()
                    """,
                    rows,
                    template="(%s, %s, %s, %s, %s)",
                )
            self.conn.commit()
            logger.info(f"Flushed {len(self.buffer)} threats to DB")
        except Exception as e:
            self.conn.rollback()
            logger.error(f"Batch insert failed: {e}")
        finally:
            self.buffer.clear()
