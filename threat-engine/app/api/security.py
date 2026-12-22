from __future__ import annotations

from fastapi import Header, HTTPException, status

from app.config import Settings


def require_api_key(settings: Settings, x_api_key: str | None) -> None:
    """Simple API-key auth for local/portfolio use.

    Security notes:
    - Set THREAT_ENGINE_API_KEY to a long random value.
    - Send it as X-API-Key header.
    - For production, put behind TLS and use stronger auth (OIDC/mTLS) and rate limiting.
    """
    if not settings.api_key or settings.api_key == "change-me-to-a-long-random-secret":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API key is not configured. Set THREAT_ENGINE_API_KEY in .env before using the API.",
        )
    if not x_api_key or x_api_key != settings.api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing API key")
