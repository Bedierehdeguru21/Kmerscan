"""
kmerScan — FastAPI Application Entry Point
Real-time malicious website blocker for the Cameroonian digital landscape
"""
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from backend.config import get_settings
from backend.routers.check_url import router as check_router
from backend.services.database import check_db_connection, close_db
from backend.services.cache import check_redis_connection, close_redis
from backend.services.gsb_service import update_threat_lists, get_gsb_status
from backend.models.schemas import HealthResponse

logger = logging.getLogger(__name__)
settings = get_settings()

_start_time = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle."""
    logger.info("kmerScan starting up...")

    # Clear settings cache to ensure fresh .env is read
    get_settings.cache_clear()

    # Prime GSB threat list cache
    await update_threat_lists()
    logger.info("Startup complete — kmerScan is live")

    yield

    # Graceful shutdown
    await close_db()
    await close_redis()
    logger.info("kmerScan shut down cleanly")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Real-time malicious website blocker tailored for the Cameroonian digital landscape. "
        "Detects MoMo scams, fake recruitment sites, phishing, and social engineering attacks."
    ),
    docs_url="/docs" if settings.debug else None,
    redoc_url="/redoc" if settings.debug else None,
    lifespan=lifespan,
)

# ── Middleware ────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "chrome-extension://*",
        "http://localhost:*",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

# Request timing middleware
@app.middleware("http")
async def add_timing_header(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    response.headers["X-Response-Time-Ms"] = str(duration_ms)
    if duration_ms > settings.max_response_time_ms:
        logger.warning(f"SLA breach: {request.url.path} took {duration_ms}ms")
    return response


# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(check_router)

# AI classification sub-service
try:
    from ai_service.api import router as ai_router
    app.include_router(ai_router, prefix="/api/v1")
except ImportError:
    pass

# Admin routes (debug only)
try:
    from backend.routers.admin import router as admin_router
    if settings.debug:
        app.include_router(admin_router)
except ImportError:
    pass


# ── Health Check ──────────────────────────────────────────────────────────────
@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    db_ok = await check_db_connection()
    redis_ok = await check_redis_connection()
    gsb = await get_gsb_status()

    status = "healthy"
    if not db_ok:
        status = "unhealthy"
    elif not redis_ok:
        status = "degraded"

    from datetime import datetime, timezone
    gsb_time = None
    if gsb.get("last_update", 0) > 0:
        gsb_time = datetime.fromtimestamp(gsb["last_update"], tz=timezone.utc)

    return HealthResponse(
        status=status,
        version=settings.app_version,
        db_connected=db_ok,
        redis_connected=redis_ok,
        gsb_last_update=gsb_time,
        uptime_seconds=round(time.time() - _start_time, 1),
    )


@app.get("/", tags=["System"])
async def root():
    return {
        "service": "kmerScan API",
        "version": settings.app_version,
        "status": "online",
        "docs": "/docs",
    }
