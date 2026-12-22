from __future__ import annotations

from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env.

    Security notes:
    - Bind to 127.0.0.1 by default (local-only).
    - API key is required for API access.
    - Event size is capped to reduce abuse / log-bomb risk.
    """

    model_config = SettingsConfigDict(env_prefix="THREAT_ENGINE_", env_file=".env", extra="ignore")

    api_key: str = Field(default="", description="API key required via X-API-Key header")
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)

    db_path: str = Field(default="./data/threat_engine.db")
    alerts_path: str = Field(default="./data/alerts.jsonl")

    rules_dir: str = Field(default="./rules")
    ioc_path: str = Field(default="./data/iocs.txt")
    log_paths: str = Field(default="./sample_logs/auth.log,./sample_logs/app.json.log")

    max_event_bytes: int = Field(default=65536, ge=1024, le=1024 * 1024)
    dedup_window_seconds: int = Field(default=300, ge=0, le=86400)
    log_level: str = Field(default="INFO")

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        # Safe default: local-only. Users can override explicitly if they understand the risk.
        allowed = {"127.0.0.1", "localhost", "::1"}
        if v not in allowed:
            # Allow but warn via config usage; we keep it explicit.
            return v
        return v

    def log_path_list(self) -> List[Path]:
        items = [p.strip() for p in self.log_paths.split(",") if p.strip()]
        return [Path(p) for p in items]

    def resolve(self, p: str | Path) -> Path:
        return Path(p).expanduser().resolve()


def get_settings() -> Settings:
    return Settings()
