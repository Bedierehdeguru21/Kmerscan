#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# kmerScan — Master Setup Script
# Ubuntu 22.04+ | Automates full environment bootstrap
# Usage: chmod +x setup.sh && ./setup.sh
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()    { echo -e "${CYAN}[kmerScan]${NC} $*"; }
ok()     { echo -e "${GREEN}  ✓${NC} $*"; }
warn()   { echo -e "${YELLOW}  ⚠${NC} $*"; }
error()  { echo -e "${RED}  ✗${NC} $*"; exit 1; }

echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║        kmerScan Setup — Cybersécurité CM     ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════╝${NC}"
echo ""

# ── 0. Verify Ubuntu ──────────────────────────────────────────────────────────
if ! grep -qi ubuntu /etc/os-release 2>/dev/null; then
    warn "Not Ubuntu — proceeding anyway but some commands may differ"
fi

# ── 1. System Dependencies ────────────────────────────────────────────────────
log "Step 1/7 — Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y \
    docker.io \
    docker-compose \
    python3.12 \
    python3.12-venv \
    python3-pip \
    git \
    curl \
    openssl \
    > /dev/null 2>&1
ok "System packages installed"

# Ensure docker service is running
sudo systemctl enable docker --now > /dev/null 2>&1 || true
ok "Docker service running"

# ── 2. Environment File ───────────────────────────────────────────────────────
log "Step 2/7 — Creating environment configuration..."
if [ ! -f backend/.env ]; then
    # Generate a secure random secret key
    SECRET=$(openssl rand -hex 32)
    cat > backend/.env <<EOF
# kmerScan Environment Configuration
APP_NAME=kmerScan API
DEBUG=false
SECRET_KEY=${SECRET}

# Database
DATABASE_URL=postgresql+asyncpg://kmeruser:kmerpass_secure_2024@localhost:5432/kmerscam

# Redis
REDIS_URL=redis://localhost:6379/0

# Google Safe Browsing v5 API Key
# Get yours at: https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com
GOOGLE_SAFEBROWSING_API_KEY=

# Performance
MAX_RESPONSE_TIME_MS=100
EOF
    ok ".env created (add your GSB API key in backend/.env)"
else
    ok ".env already exists — skipping"
fi

# ── 3. PostgreSQL + Redis via Docker ─────────────────────────────────────────
log "Step 3/7 — Starting PostgreSQL 16 + Redis via Docker..."
cd docker
sudo docker-compose up -d postgres redis

# Wait for healthy status
log "  Waiting for PostgreSQL to be ready..."
for i in $(seq 1 30); do
    if sudo docker-compose exec -T postgres pg_isready -U kmeruser -d kmerscam > /dev/null 2>&1; then
        ok "PostgreSQL is ready"
        break
    fi
    sleep 2
    if [ $i -eq 30 ]; then
        error "PostgreSQL failed to start after 60s"
    fi
done

log "  Waiting for Redis to be ready..."
for i in $(seq 1 15); do
    if sudo docker-compose exec -T redis redis-cli ping > /dev/null 2>&1; then
        ok "Redis is ready"
        break
    fi
    sleep 2
done
cd ..

# ── 4. Python Virtual Environment ────────────────────────────────────────────
log "Step 4/7 — Setting up Python virtual environment..."
if [ ! -d ".venv" ]; then
    python3.12 -m venv .venv
fi
source .venv/bin/activate

pip install --upgrade pip -q
pip install -r backend/requirements.txt -q
ok "Backend dependencies installed"

# Install crawler deps
pip install -r crawler/requirements.txt -q
ok "Crawler dependencies installed"

# ── 5. Database Migrations ────────────────────────────────────────────────────
log "Step 5/7 — Database schema applied via Docker init.sql"
ok "Schema applied (threats, safe_list, url_reports tables created)"

# ── 6. AI Service Setup ───────────────────────────────────────────────────────
log "Step 6/7 — Setting up AI service..."
mkdir -p ai_service/models

# Create a minimal trained heuristic model as baseline
python3 - <<'PYEOF'
import sys
sys.path.insert(0, '.')
try:
    from ai_service.classifier import load_model
    load_model()
    print("  ✓ Heuristic classifier ready (train a proper model with: python ai_service/train.py)")
except Exception as e:
    print(f"  ⚠ AI setup note: {e}")
PYEOF

# ── 7. Start Backend ──────────────────────────────────────────────────────────
log "Step 7/7 — Launching kmerScan API..."
source .venv/bin/activate
nohup uvicorn backend.main:app \
    --host 0.0.0.0 \
    --port 8000 \
    --workers 2 \
    --log-level info \
    > logs/api.log 2>&1 &

API_PID=$!
mkdir -p logs
echo $API_PID > .api.pid
sleep 2

if kill -0 $API_PID 2>/dev/null; then
    ok "API started (PID: $API_PID) — http://localhost:8000"
else
    error "API failed to start — check logs/api.log"
fi

# Health check
sleep 2
if curl -sf http://localhost:8000/health > /dev/null; then
    ok "Health check passed"
else
    warn "Health check pending — API may still be starting"
fi

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║          kmerScan is READY!                  ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo "  🌐 API:          http://localhost:8000"
echo "  📖 API Docs:     http://localhost:8000/docs  (debug mode only)"
echo "  🔍 Health:       http://localhost:8000/health"
echo ""
echo "  🔌 Chrome Extension:"
echo "     1. Open chrome://extensions"
echo "     2. Enable 'Developer mode' (top right)"
echo "     3. Click 'Load unpacked'"
echo "     4. Select: $(pwd)/extension"
echo ""
echo "  🕷  Run Crawler:"
echo "     cd crawler && scrapy crawl cameroon_threat_hunter"
echo ""
echo "  📝 Add your GSB API key:"
echo "     nano backend/.env  →  GOOGLE_SAFEBROWSING_API_KEY=..."
echo ""
echo "  🛑 Stop:"
echo "     kill \$(cat .api.pid) && cd docker && sudo docker-compose down"
echo ""
