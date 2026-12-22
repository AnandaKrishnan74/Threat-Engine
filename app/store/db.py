from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.models import Alert, Event


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    src_ip TEXT,
    action TEXT,
    status TEXT,
    severity INTEGER NOT NULL,
    message TEXT NOT NULL,
    raw TEXT NOT NULL,
    metadata TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    group_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    count INTEGER NOT NULL,
    mitre_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def _dt(value: datetime) -> str:
    return value.isoformat()


def insert_event(conn: sqlite3.Connection, event: Event) -> int:
    cur = conn.execute(
        """
        INSERT INTO events (timestamp, source, host, user, src_ip, action, status, severity, message, raw, metadata)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _dt(event.timestamp),
            event.source,
            event.host,
            event.user,
            event.src_ip,
            event.action,
            event.status,
            event.severity,
            event.message,
            event.raw,
            json.dumps(event.metadata, ensure_ascii=False),
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def insert_alert(conn: sqlite3.Connection, alert: Alert) -> int:
    cur = conn.execute(
        """
        INSERT INTO alerts (timestamp, rule_id, rule_name, severity, message, group_json, evidence_json, count, mitre_json, tags_json, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _dt(alert.timestamp),
            alert.rule_id,
            alert.rule_name,
            alert.severity,
            alert.message,
            json.dumps(alert.group, ensure_ascii=False),
            json.dumps(alert.evidence, ensure_ascii=False),
            alert.count,
            json.dumps(alert.mitre, ensure_ascii=False),
            json.dumps(alert.tags, ensure_ascii=False),
            alert.status,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def list_events(conn: sqlite3.Connection, limit: int = 100, source: Optional[str] = None, src_ip: Optional[str] = None, user: Optional[str] = None) -> List[Dict[str, Any]]:
    limit = max(1, min(limit, 500))
    clauses = []
    params: List[Any] = []
    if source:
        clauses.append("source = ?")
        params.append(source)
    if src_ip:
        clauses.append("src_ip = ?")
        params.append(src_ip)
    if user:
        clauses.append("user = ?")
        params.append(user)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?",
        (*params, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["metadata"] = json.loads(d.pop("metadata") or "{}")
        out.append(d)
    return out


def list_alerts(conn: sqlite3.Connection, limit: int = 100, severity: Optional[str] = None, rule_id: Optional[str] = None) -> List[Dict[str, Any]]:
    limit = max(1, min(limit, 500))
    clauses = []
    params: List[Any] = []
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if rule_id:
        clauses.append("rule_id = ?")
        params.append(rule_id)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
        (*params, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["group"] = json.loads(d.pop("group_json") or "{}")
        d["evidence"] = json.loads(d.pop("evidence_json") or "[]")
        d["mitre"] = json.loads(d.pop("mitre_json") or "[]")
        d["tags"] = json.loads(d.pop("tags_json") or "[]")
        out.append(d)
    return out


def get_stats(conn: sqlite3.Connection) -> Dict[str, Any]:
    events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
    alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
    by_sev_rows = conn.execute("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity").fetchall()
    by_sev = {r["severity"]: r["c"] for r in by_sev_rows}
    return {"events": events, "alerts": alerts, "alerts_by_severity": by_sev}


def recent_alert_exists(conn: sqlite3.Connection, rule_id: str, group_json: str, since_iso: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM alerts
        WHERE rule_id = ? AND group_json = ? AND timestamp >= ?
        LIMIT 1
        """,
        (rule_id, group_json, since_iso),
    ).fetchone()
    return row is not None
