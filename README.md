# 🛡️ kmerScan — Cybersécurité Camerounaise

Real-time malicious website blocker tailored for the Cameroonian digital landscape. Detects MoMo scams, fake recruitment sites, phishing, government impersonation, and Cameroonian social engineering patterns.

---

## Architecture

```
kmerScan/
├── backend/              # FastAPI async API (Python 3.12+)
│   ├── main.py           # App entry point + middleware
│   ├── config.py         # Pydantic Settings
│   ├── routers/
│   │   └── check_url.py  # /check-url endpoint (<100ms target)
│   ├── models/
│   │   ├── db_models.py  # SQLAlchemy 2.0 ORM models
│   │   └── schemas.py    # Pydantic validation schemas
│   ├── services/
│   │   ├── database.py   # Async SQLAlchemy pool
│   │   ├── cache.py      # Redis + Bloom filter O(1) lookup
│   │   └── gsb_service.py # Google Safe Browsing v5 integration
│   └── middleware/
│       └── kmer_engine.py # Cameroonian pattern scanner
├── extension/            # Chrome Manifest V3
│   ├── manifest.json
│   ├── src/
│   │   ├── background.js # Service worker + URL interception
│   │   └── content.js    # Shadow DOM LOW risk injector
│   ├── pages/
│   │   ├── blocked.html  # HIGH risk block page
│   │   ├── warning.html  # MEDIUM risk warning + bypass token
│   │   ├── popup.html    # Extension popup
│   │   └── popup.js
│   └── rules/
│       └── blocked_urls.json # declarativeNetRequest rules
├── crawler/              # Scrapy threat hunter
│   ├── spiders/
│   │   └── cameroon_spider.py
│   └── pipelines.py
├── ai_service/           # URL classification
│   └── classifier.py     # Feature extraction + heuristic/ML classifier
├── docker/
│   ├── docker-compose.yml # PostgreSQL 16 + Redis 7
│   └── init.sql          # Schema + seed data
├── setup.sh              # One-command bootstrap
└── Makefile              # Developer workflow
```

---

## Quick Start

### 1. First-time setup
```bash
git clone <repo> kmerScan && cd kmerScan
chmod +x setup.sh && ./setup.sh
```

### 2. Manual steps
```bash
# Start databases
make db-start

# Start API (dev mode)
make start

# Test a suspicious URL
make test-url

# Check health
make health
```

### 3. Load Chrome Extension
1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the `extension/` directory

---

## Risk Levels

| Level | Label  | Action | Example Trigger |
|-------|--------|--------|-----------------|
| 0 | SAFE | Allow | `mtn.cm`, `google.com` |
| 1 | LOW | Shadow DOM banner | Suspicious TLD `.xyz`, high entropy |
| 2 | MEDIUM | Soft redirect + bypass token | 3+ scam keywords matched |
| 3 | HIGH | Hard block (declarativeNetRequest) | DB hit, GSB hit, brand impersonation + keywords |

---

## Threat Categories

| Category | Description | Example |
|----------|-------------|---------|
| `momo_scam` | Mobile Money fraud | `mobile-money-code-secret.top` |
| `fake_recruitment` | Fake concours/recrutement | `concours-gendarmerie-2024.xyz` |
| `fake_promo` | Fake MTN/Orange promos | `mtn-bonus-gratuit.top` |
| `fake_govt` | Government impersonation | `presidence-cameroun-avis.xyz` |
| `phishing` | Generic credential theft | |
| `pyramid_scheme` | Investment fraud | `investissement-200pct.top` |

---

## API Endpoints

```
POST /api/v1/check-url        # Main URL check (<100ms)
POST /api/v1/report-url       # Submit URL for review
POST /api/v1/validate-bypass  # Validate medium-risk bypass token
GET  /health                  # System health check
```

---

## Configuration

Edit `backend/.env`:
```env
GOOGLE_SAFEBROWSING_API_KEY=your_key_here
SECRET_KEY=your_secret_here
DATABASE_URL=postgresql+asyncpg://kmeruser:pass@localhost:5432/kmerscam
REDIS_URL=redis://localhost:6379/0
```

Get a GSB API key at: https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com

---

## Performance

The `/check-url` pipeline is optimized for sub-100ms response:

1. **Redis cache** → O(1) hit = ~2ms return
2. **Bloom filter** → O(1) high-risk pre-check
3. **PostgreSQL** → Indexed `url_hash` lookup (HASH index)
4. **GSB** → Local hash prefix cache, full API only on prefix match
5. **Kmer Engine** → Pure Python regex, ~5ms for full scan

---

## Running the Crawler

```bash
# Full Cameroonian threat hunt
make crawl

# With debug output
make crawl-debug
```

The crawler respects `robots.txt`, uses a 2s delay, and targets:
- Cameroonian job boards and directories
- Facebook link previews (`l.facebook.com` redirects)
- Suspicious TLD domains linked from CM-centric content

---

## Testing

```bash
make test          # Full test suite
make test-url      # Test against known malicious URL
make test-safe     # Test against google.com
```

---

*Built for the Cameroonian digital ecosystem — protecting against MoMo scams, fake concours, and social engineering at scale.*
