from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import List, Optional

from app.alert.notifier import notify
from app.config import Settings
from app.detect.engine import DetectionEngine
from app.detect.rules_loader import load_rules
from app.enrich.threat_intel import ThreatIntel
from app.models import Alert, Event
from app.store.db import connect, init_db, insert_alert, insert_event, recent_alert_exists


@dataclass
class EngineRuntime:
    settings: Settings
    conn: any
    intel: ThreatIntel
    detector: DetectionEngine


def build_runtime(settings: Settings) -> EngineRuntime:
    conn = connect(settings.resolve(settings.db_path))
    init_db(conn)
    rules = load_rules(settings.resolve(settings.rules_dir))
    intel = ThreatIntel(settings.resolve(settings.ioc_path))
    detector = DetectionEngine(rules=rules, dedup_window_seconds=settings.dedup_window_seconds)
    return EngineRuntime(settings=settings, conn=conn, intel=intel, detector=detector)


def handle_event(runtime: EngineRuntime, event: Event) -> List[Alert]:
    """Run one event through the full pipeline: enrich -> store -> detect -> alert/store."""
    # 1) Enrich
    runtime.intel.enrich(event)

    # 2) Store raw+normalized event
    event_id = insert_event(runtime.conn, event)
    event.id = event_id

    # 3) Detect
    alerts = runtime.detector.process_event(event)

    # 4) Alert + persist alerts (with DB-level dedup as extra safety)
    emitted: List[Alert] = []
    for alert in alerts:
        group_json = json.dumps(alert.group, ensure_ascii=False, sort_keys=True)
        since_iso = (alert.timestamp - timedelta(seconds=runtime.settings.dedup_window_seconds)).isoformat()
        if runtime.settings.dedup_window_seconds > 0 and recent_alert_exists(runtime.conn, alert.rule_id, group_json, since_iso):
            continue
        alert_id = insert_alert(runtime.conn, alert)
        alert.id = alert_id
        notify(alert, runtime.settings.resolve(runtime.settings.alerts_path))
        emitted.append(alert)
    return emitted
