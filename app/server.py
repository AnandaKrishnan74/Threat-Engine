from __future__ import annotations

from fastapi import FastAPI

from app.api.routes import router
from app.config import get_settings
from app.pipeline import build_runtime


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Threat Engine",
        description="A learning-focused threat detection engine that turns security events into intelligence.",
        version="0.1.0",
    )
    app.state.settings = settings
    app.state.runtime = build_runtime(settings)
    app.include_router(router)
    return app


app = create_app()
