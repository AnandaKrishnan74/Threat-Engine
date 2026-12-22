from __future__ import annotations

from pathlib import Path
from typing import Callable, Dict, Iterable, List, Tuple

from app.models import Event
from app.normalize.normalizer import normalize_line


def _source_hint_for_path(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".json") or name.endswith(".jsonl") or "json" in name:
        return "json"
    if "auth" in name or "syslog" in name or "secure" in name:
        return "auth"
    if "firewall" in name or "ufw" in name:
        return "firewall"
    return "auto"


def process_file(
    path: str | Path,
    on_event: Callable[[Event], None],
    source_hint: str | None = None,
    max_bytes: int = 65536,
) -> Dict[str, int]:
    """Read a log file line-by-line and emit normalized events.

    on_event is a callback (e.g. store + detect + alert). This keeps ingestion
    decoupled from detection/storage.
    """
    p = Path(path)
    stats = {"lines": 0, "parsed": 0, "skipped": 0}
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Log file not found: {p}")

    hint = source_hint or _source_hint_for_path(p)
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            stats["lines"] += 1
            if len(line.encode("utf-8", errors="ignore")) > max_bytes:
                stats["skipped"] += 1
                continue
            evt = normalize_line(line, source_hint=hint)
            if evt is None:
                stats["skipped"] += 1
                continue
            # Tag source hint metadata for learning/debugging
            evt.metadata.setdefault("ingest_file", str(p))
            on_event(evt)
            stats["parsed"] += 1
    return stats
