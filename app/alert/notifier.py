from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from app.models import Alert

console = Console()


SEVERITY_STYLE = {
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold red",
}


def render_alert(alert: Alert) -> None:
    style = SEVERITY_STYLE.get(alert.severity.lower(), "white")
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_row("Rule", f"{alert.rule_name} ({alert.rule_id})")
    table.add_row("Severity", alert.severity.upper())
    table.add_row("Time", alert.timestamp.isoformat())
    table.add_row("Count", str(alert.count))
    if alert.group:
        table.add_row("Group", json.dumps(alert.group, ensure_ascii=False))
    if alert.mitre:
        table.add_row("MITRE", ", ".join(alert.mitre))
    table.add_row("Message", alert.message)
    console.print(Panel(table, title="THREAT ALERT", border_style=style))


def write_alert_jsonl(alert: Alert, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(alert.model_dump_json() + "\n")


def notify(alert: Alert, alerts_path: str | Path) -> None:
    render_alert(alert)
    write_alert_jsonl(alert, alerts_path)
