BOT_NAME = "kmerScan"
SPIDER_MODULES = ["spiders"]
NEWSPIDER_MODULE = "spiders"

ROBOTSTXT_OBEY = True
DOWNLOAD_DELAY = 2.0
RANDOMIZE_DOWNLOAD_DELAY = True
CONCURRENT_REQUESTS = 4
CONCURRENT_REQUESTS_PER_DOMAIN = 1
AUTOTHROTTLE_ENABLED = True

LOG_LEVEL = "INFO"

POSTGRES_DSN = "host=localhost dbname=kmerscam user=kmeruser password=kmerpass2024"

# ITEM_PIPELINES = {
#     "pipelines.ThreatPipeline": 300,
# }

FEEDS = {
    "output/threats_%(time)s.jsonl": {
        "format": "jsonlines",
        "encoding": "utf8",
    }
}

HTTPCACHE_ENABLED = True
HTTPCACHE_EXPIRATION_SECS = 3600
HTTPCACHE_DIR = ".httpcache"

USER_AGENT = "kmerScanBot/1.0 (+https://kmerscan.cm/bot)"

DEPTH_LIMIT = 3
CLOSESPIDER_PAGECOUNT = 500
RETRY_ENABLED = True
RETRY_TIMES = 2
