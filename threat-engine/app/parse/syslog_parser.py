from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from app.models import Event

# Examples:
# Jan 10 06:25:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 4242 ssh2
# Jan 10 06:25:02 web01 sshd[1234]: Accepted password for alice from 198.51.100.20 port 5111 ssh2
# 2026-12-21T10:00:00Z firewall01 ufw: BLOCK SRC=203.0.113.10 DST=10.0.0.5 PROTO=TCP DPT=22

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T[^\s]+)\s+(?P<host>\S+)\s+(?P<proc>[\w\-/]+):\s+(?P<msg>.*)$")

FAILED_PASS_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
ACCEPTED_PASS_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
UFW_BLOCK_RE = re.compile(r"\bUFW BLOCK\b.*\bSRC=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b.*\bDPT=(?P<dpt>\d+)")
SUDO_RE = re.compile(r"sudo:?\s+(?P<user>\S+)\s+:.*COMMAND=(?P<cmd>.*)$")

MONTHS = {m: i for i, m in enumerate(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], start=1)}


def _parse_syslog_ts(month: str, day: str, t: str) -> datetime:
    # Syslog lines often omit year; assume current year (good enough for learning/MVP).
    now = datetime.now(timezone.utc)
    try:
        return datetime(now.year, MONTHS[month], int(day), int(t[0:2]), int(t[3:5]), int(t[6:8]), tzinfo=timezone.utc)
    except Exception:
        return now


def parse_syslog_line(line: str, default_source: str = "auth") -> Optional[Event]:
    line = line.rstrip("\n")
    if not line.strip():
        return None

    host = "unknown"
    proc = "unknown"
    msg = line.strip()
    ts = datetime.now(timezone.utc)

    m = ISO_RE.match(line.strip())
    if m:
        ts_raw = m.group("ts").replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(ts_raw)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            ts = ts.astimezone(timezone.utc)
        except ValueError:
            ts = datetime.now(timezone.utc)
        host = m.group("host")
        proc = m.group("proc")
        msg = m.group("msg")
    else:
        m2 = SYSLOG_RE.match(line.strip())
        if m2:
            ts = _parse_syslog_ts(m2.group("month"), m2.group("day"), m2.group("time"))
            host = m2.group("host")
            proc = m2.group("proc")
            msg = m2.group("msg")
        else:
            # Unknown format: keep as raw event so it is not lost.
            return Event(timestamp=ts, source=default_source, host=host, message=msg[:500], raw=line, action="raw")

    source = "auth" if proc in {"sshd", "sudo", "su"} else ("firewall" if "ufw" in proc.lower() or "UFW" in msg else default_source)
    action = "log"
    status: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    severity = 1

    mf = FAILED_PASS_RE.search(msg)
    if mf:
        action, status, severity = "login", "failed", 5
        user, src_ip = mf.group("user"), mf.group("ip")
    ma = ACCEPTED_PASS_RE.search(msg)
    if ma:
        action, status, severity = "login", "success", 2
        user, src_ip = ma.group("user"), ma.group("ip")
    mi = INVALID_USER_RE.search(msg)
    if mi and not user:
        action, status, severity = "login", "failed", 4
        user, src_ip = mi.group("user"), mi.group("ip")
    mu = UFW_BLOCK_RE.search(msg)
    if mu:
        action, status, severity, source = "connection", "blocked", 3, "firewall"
        src_ip = mu.group("ip")
    ms = SUDO_RE.search(msg)
    if ms:
        action, status, severity, source = "sudo", "success", 4, "auth"
        user = ms.group("user")

    return Event(
        timestamp=ts,
        source=source,
        host=host,
        user=user,
        src_ip=src_ip,
        action=action,
        status=status,
        severity=severity,
        message=msg[:1000],
        raw=line,
        metadata={"process": proc},
    )
