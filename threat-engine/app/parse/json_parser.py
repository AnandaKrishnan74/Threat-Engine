from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.models import Event


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        # assume unix seconds
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str) and value.strip():
        s = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def parse_json_line(line: str, default_source: str = "app") -> Optional[Event]:
    """Parse a JSON log line into a normalized Event.
    Expected flexible keys: timestamp/time/ts, level, user, src_ip/ip, action/event, status, host, msg/message.
    """
    line = line.strip()
    if not line:
        return None
    try:
        data: Dict[str, Any] = json.loads(line)
    except json.JSONDecodeError:
        return None

    msg = str(data.get("message") or data.get("msg") or data.get("event") or "").strip()
    action = data.get("action") or data.get("event_type") or data.get("event")
    status = data.get("status") or data.get("outcome")
    severity = int(data.get("severity", 0) or 0)
    event = Event(
        timestamp=_parse_ts(data.get("timestamp") or data.get("time") or data.get("ts")),
        source=str(data.get("source") or default_source),
        host=str(data.get("host") or data.get("hostname") or "unknown"),
        user=(str(data["user"]) if data.get("user") not in (None, "") else None),
        src_ip=(str(data.get("src_ip") or data.get("ip") or data.get("remote_addr")) or None),
        action=(str(action) if action not in (None, "") else None),
        status=(str(status) if status not in (None, "") else None),
        severity=max(0, min(severity, 10)),
        message=msg or line[:500],
        raw=line,
        metadata={k: v for k, v in data.items() if k not in {"timestamp", "time", "ts", "message", "msg", "host", "hostname", "user", "src_ip", "ip", "remote_addr", "action", "event_type", "event", "status", "outcome", "severity", "source"}},
    )
    return event
