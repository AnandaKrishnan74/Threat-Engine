from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.api.security import require_api_key
from app.config import Settings, get_settings
from app.models import Event
from app.normalize.normalizer import normalize_line
from app.pipeline import EngineRuntime, build_runtime, handle_event
from app.store.db import get_stats, list_alerts, list_events
from app.detect.rules_loader import load_rules


router = APIRouter()


class IngestLineRequest(BaseModel):
    line: str = Field(..., min_length=1, description="Raw log line")
    source_hint: str = Field(default="auto", description="auto|json|auth|syslog|firewall")


class IngestEventRequest(BaseModel):
    event: Dict[str, Any]


class IngestBatchRequest(BaseModel):
    lines: List[str] = Field(default_factory=list)
    source_hint: str = "auto"


def get_runtime(request: Request) -> EngineRuntime:
    return request.app.state.runtime


def get_cfg(request: Request) -> Settings:
    return request.app.state.settings


def auth(request: Request, x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    require_api_key(get_cfg(request), x_api_key)


@router.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@router.get("/stats")
def stats(runtime: EngineRuntime = Depends(get_runtime), _: None = Depends(auth)) -> Dict[str, Any]:
    return get_stats(runtime.conn)


@router.get("/events")
def events(
    limit: int = Query(default=50, ge=1, le=500),
    source: Optional[str] = None,
    src_ip: Optional[str] = None,
    user: Optional[str] = None,
    runtime: EngineRuntime = Depends(get_runtime),
    _: None = Depends(auth),
) -> Dict[str, Any]:
    return {"items": list_events(runtime.conn, limit=limit, source=source, src_ip=src_ip, user=user)}


@router.get("/alerts")
def alerts(
    limit: int = Query(default=50, ge=1, le=500),
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
    runtime: EngineRuntime = Depends(get_runtime),
    _: None = Depends(auth),
) -> Dict[str, Any]:
    return {"items": list_alerts(runtime.conn, limit=limit, severity=severity, rule_id=rule_id)}


@router.post("/ingest/line")
def ingest_line(
    payload: IngestLineRequest,
    runtime: EngineRuntime = Depends(get_runtime),
    settings: Settings = Depends(get_cfg),
    _: None = Depends(auth),
) -> Dict[str, Any]:
    if len(payload.line.encode("utf-8", errors="ignore")) > settings.max_event_bytes:
        raise HTTPException(status_code=413, detail="Log line too large")
    evt = normalize_line(payload.line, source_hint=payload.source_hint)
    if evt is None:
        raise HTTPException(status_code=400, detail="Could not parse log line")
    alerts = handle_event(runtime, evt)
    return {"event_id": evt.id, "alerts": [a.model_dump(mode="json") for a in alerts]}


@router.post("/ingest/event")
def ingest_event(
    payload: IngestEventRequest,
    runtime: EngineRuntime = Depends(get_runtime),
    _: None = Depends(auth),
) -> Dict[str, Any]:
    try:
        evt = Event.model_validate(payload.event)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid event: {e}")
    alerts = handle_event(runtime, evt)
    return {"event_id": evt.id, "alerts": [a.model_dump(mode="json") for a in alerts]}


@router.post("/ingest/batch")
def ingest_batch(
    payload: IngestBatchRequest,
    runtime: EngineRuntime = Depends(get_runtime),
    settings: Settings = Depends(get_cfg),
    _: None = Depends(auth),
) -> Dict[str, Any]:
    if len(payload.lines) > 1000:
        raise HTTPException(status_code=400, detail="Batch too large (max 1000 lines)")
    parsed = 0
    alerts_out: List[Dict[str, Any]] = []
    for line in payload.lines:
        if len(line.encode("utf-8", errors="ignore")) > settings.max_event_bytes:
            continue
        evt = normalize_line(line, source_hint=payload.source_hint)
        if not evt:
            continue
        parsed += 1
        for a in handle_event(runtime, evt):
            alerts_out.append(a.model_dump(mode="json"))
    return {"parsed": parsed, "alerts_count": len(alerts_out), "alerts": alerts_out}


@router.post("/rules/reload")
def reload_rules(runtime: EngineRuntime = Depends(get_runtime), settings: Settings = Depends(get_cfg), _: None = Depends(auth)) -> Dict[str, Any]:
    rules = load_rules(settings.resolve(settings.rules_dir))
    runtime.detector.reload_rules(rules)
    return {"loaded_rules": len(runtime.detector.rules)}
