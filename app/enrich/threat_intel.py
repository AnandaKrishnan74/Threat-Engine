from __future__ import annotations

from pathlib import Path
from typing import Dict, Set

from app.models import Event


class ThreatIntel:
    """Simple local threat-intel enrichment.

    Loads indicators of compromise (IOCs) from a plain text file (one per line).
    Lines starting with '#' are comments. This keeps the project offline and safe.

    In a real system this could pull from feeds (MISP, OTX, etc.) with validation.
    """

    def __init__(self, ioc_path: str | Path | None = None) -> None:
        self.bad_ips: Set[str] = set()
        self.bad_users: Set[str] = set()
        self.source_path: str | None = None
        if ioc_path:
            self.load(ioc_path)

    def load(self, path: str | Path) -> None:
        p = Path(path)
        self.source_path = str(p)
        if not p.exists():
            return
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # format: ip:1.2.3.4 or user:admin or just an IP
            if line.lower().startswith("ip:"):
                self.bad_ips.add(line.split(":", 1)[1].strip())
            elif line.lower().startswith("user:"):
                self.bad_users.add(line.split(":", 1)[1].strip())
            elif self._looks_like_ip(line):
                self.bad_ips.add(line)
            else:
                # treat as username indicator
                self.bad_users.add(line)

    @staticmethod
    def _looks_like_ip(value: str) -> bool:
        parts = value.split(".")
        if len(parts) != 4:
            return False
        return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

    def enrich(self, event: Event) -> Event:
        matches: Dict[str, str] = {}
        if event.src_ip and event.src_ip in self.bad_ips:
            matches["src_ip"] = "known_bad_ip"
            event.severity = max(event.severity, 8)
        if event.user and event.user in self.bad_users:
            matches["user"] = "known_bad_user"
            event.severity = max(event.severity, 7)
        if matches:
            event.metadata["threat_intel"] = matches
            existing = event.metadata.get("tags") or []
            event.metadata["tags"] = list(sorted(set(existing + ["threat_intel_match"])))
        return event
