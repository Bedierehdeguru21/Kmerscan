# kmerScan Makefile
# Usage: make <target>

.PHONY: setup start stop restart test crawl clean logs lint health

VENV = .venv
PYTHON = $(VENV)/bin/python
PIP = $(VENV)/bin/pip
UVICORN = $(VENV)/bin/uvicorn
SCRAPY = $(VENV)/bin/scrapy

# ── Bootstrap ─────────────────────────────────────────────────────────────────

setup:
	@echo "🚀 Setting up kmerScan..."
	@chmod +x setup.sh && ./setup.sh

venv:
	python3.12 -m venv $(VENV)
	$(PIP) install --upgrade pip -q
	$(PIP) install -r backend/requirements.txt -q
	$(PIP) install -r crawler/requirements.txt -q
	@echo "✓ Virtual environment ready"

# ── Database ──────────────────────────────────────────────────────────────────

db-start:
	cd docker && sudo docker-compose up -d postgres redis
	@echo "✓ PostgreSQL + Redis started"

db-stop:
	cd docker && sudo docker-compose down

db-reset:
	cd docker && sudo docker-compose down -v && sudo docker-compose up -d postgres redis

db-shell:
	sudo docker exec -it kmerScan_postgres psql -U kmeruser -d kmerscam

# ── API ───────────────────────────────────────────────────────────────────────

start:
	mkdir -p logs
	$(UVICORN) backend.main:app --host 0.0.0.0 --port 8000 --reload --log-level info

start-prod:
	mkdir -p logs
	$(UVICORN) backend.main:app \
		--host 0.0.0.0 \
		--port 8000 \
		--workers 4 \
		--log-level warning \
		--access-log

# ── Testing ───────────────────────────────────────────────────────────────────

test:
	$(VENV)/bin/pytest backend/tests/ -v --asyncio-mode=auto

test-url:
	@curl -s -X POST http://localhost:8000/api/v1/check-url \
		-H "Content-Type: application/json" \
		-d '{"url": "http://mtn-cameroon-bonus.top/promo"}' | python3 -m json.tool

test-safe:
	@curl -s -X POST http://localhost:8000/api/v1/check-url \
		-H "Content-Type: application/json" \
		-d '{"url": "https://www.google.com"}' | python3 -m json.tool

health:
	@curl -s http://localhost:8000/health | python3 -m json.tool

# ── Crawler ───────────────────────────────────────────────────────────────────

crawl:
	cd crawler && $(SCRAPY) crawl cameroon_threat_hunter -L INFO

crawl-debug:
	cd crawler && $(SCRAPY) crawl cameroon_threat_hunter -L DEBUG

# ── AI Model Training ─────────────────────────────────────────────────────────

train:
	$(PYTHON) ai_service/train.py

# ── Utilities ─────────────────────────────────────────────────────────────────

logs:
	@tail -f logs/api.log

lint:
	$(VENV)/bin/ruff check backend/ ai_service/ crawler/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; true
	find . -name "*.pyc" -delete 2>/dev/null; true
	rm -rf .pytest_cache htmlcov

help:
	@echo ""
	@echo "kmerScan — Available Commands:"
	@echo "  make setup        Full bootstrap (first time)"
	@echo "  make start        Start API in dev mode (hot reload)"
	@echo "  make start-prod   Start API in production mode"
	@echo "  make db-start     Start PostgreSQL + Redis"
	@echo "  make db-shell     Open psql shell"
	@echo "  make test         Run test suite"
	@echo "  make test-url     Test a suspicious URL"
	@echo "  make health       API health check"
	@echo "  make crawl        Run threat crawler"
	@echo "  make train        Train AI classifier"
	@echo "  make logs         Tail API logs"
	@echo ""
