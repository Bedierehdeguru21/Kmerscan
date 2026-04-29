import pathlib
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(pathlib.Path(__file__).parent / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # App
    app_name: str = "kmerScan API"
    app_version: str = "1.0.0"
    debug: bool = False
    secret_key: str = "CHANGE_ME_IN_PRODUCTION_USE_STRONG_SECRET"

    # Database
    database_url: str = "postgresql+asyncpg://kmeruser:kmerpass2024@localhost:5432/kmerscam"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    redis_cache_ttl: int = 3600          # 1 hour for safe URLs
    redis_high_risk_ttl: int = 86400     # 24 hours for high-risk URLs

    # Google Safe Browsing v5
    google_safebrowsing_api_key: str = ""
    gsb_update_interval: int = 1800      # 30 minutes

    # Performance targets
    max_response_time_ms: int = 100

    # Bypass token settings
    bypass_token_ttl: int = 300          # 5 minutes


@lru_cache
def get_settings() -> Settings:
    return Settings()
