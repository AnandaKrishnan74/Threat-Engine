from __future__ import annotations

from typing import Optional

from app.models import Event
from app.parse.json_parser import parse_json_line
from app.parse.syslog_parser import parse_syslog_line


def normalize_line(line: str, source_hint: str = "auto") -> Optional[Event]:
    """Parse a raw log line into a normalized Event.

    source_hint:
      - "json" / "app": force JSON parser
      - "auth" / "syslog": force syslog parser
      - "auto": try JSON first, then syslog
    """
    raw = line.rstrip("\n")
    if not raw.strip():
        return None

    hint = (source_hint or "auto").lower()
    if hint in {"json", "app"}:
        return parse_json_line(raw, default_source="app")

    if hint in {"auth", "syslog", "firewall"}:
        return parse_syslog_line(raw, default_source=hint)

    # auto-detect: JSON lines start with '{'
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        evt = parse_json_line(raw, default_source="app")
        if evt:
            return evt
    # fallback to syslog
    evt = parse_syslog_line(raw, default_source="auth")
    if evt:
        return evt
    # last resort: keep raw
    return Event(source="unknown", message=raw[:500], raw=raw, action="raw")
