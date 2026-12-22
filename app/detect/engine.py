from __future__ import annotations

import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Tuple

from app.models import Alert, Event, Rule


def _get_field(event: Event, field: str) -> Any:
    # Support top-level event fields; fallback to metadata.
    if hasattr(event, field):
        return getattr(event, field)
    return event.metadata.get(field)


def _matches(rule: Rule, event: Event) -> bool:
    """Return True if the event matches the rule's match/condition."""
    m = rule.match
    # Simple flat match fields
    for field in ("source", "action", "status", "host", "user"):
        expected = getattr(m, field)
        if expected is not None and str(_get_field(event, field)).lower() != str(expected).lower():
            return False
    if m.message_contains:
        if m.message_contains.lower() not in (event.message or "").lower():
            return False

    # Flexible condition.equals / condition.contains
    for k, v in rule.condition.equals.items():
        actual = _get_field(event, k)
        if str(actual).lower() != str(v).lower():
            return False
    for k, v in rule.condition.contains.items():
        actual = _get_field(event, k)
        if v.lower() not in str(actual or "").lower():
            return False
    return True


def _group_key(rule: Rule, event: Event) -> Tuple[Tuple[str, str], ...]:
    parts: List[Tuple[str, str]] = []
    for field in rule.group_by:
        val = _get_field(event, field)
        parts.append((field, "" if val is None else str(val)))
    return tuple(parts)


def _group_dict(key: Tuple[Tuple[str, str], ...]) -> Dict[str, Any]:
    return {k: v for k, v in key}


class DetectionEngine:
    """Stateful rule engine.

    - Evaluates each incoming normalized event against loaded rules.
    - Keeps a sliding time window of matching events per (rule, group).
    - Fires an alert when the threshold is reached.
    - Deduplicates alerts for the same (rule, group) within dedup_window_seconds.

    This is intentionally simple and readable for learning. Production SIEMs use
    optimized streams/indexes, but the core concept is the same.
    """

    def __init__(self, rules: List[Rule], dedup_window_seconds: int = 300) -> None:
        self.rules = [r for r in rules if r.enabled]
        self.dedup_window_seconds = dedup_window_seconds
        self.state: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Deque[Dict[str, Any]]] = defaultdict(deque)
        self.last_alert_at: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], datetime] = {}

    def reload_rules(self, rules: List[Rule]) -> None:
        self.rules = [r for r in rules if r.enabled]

    def process_event(self, event: Event) -> List[Alert]:
        alerts: List[Alert] = []
        for rule in self.rules:
            if not _matches(rule, event):
                continue
            key = (rule.id, _group_key(rule, event))
            window = self.state[key]
            window.append({
                "timestamp": event.timestamp.isoformat(),
                "source": event.source,
                "host": event.host,
                "user": event.user,
                "src_ip": event.src_ip,
                "action": event.action,
                "status": event.status,
                "message": event.message,
                "severity": event.severity,
            })

            # prune old events outside the window
            cutoff = event.timestamp - timedelta(minutes=rule.window.minutes)
            while window and datetime.fromisoformat(window[0]["timestamp"]) < cutoff:
                window.popleft()

            if len(window) >= rule.window.threshold:
                if self._is_deduped(key, event.timestamp):
                    continue
                alert = self._build_alert(rule, key[1], list(window), event)
                alerts.append(alert)
                self.last_alert_at[key] = event.timestamp
                # reset window after alert to avoid repeated firing on same burst
                window.clear()
        return alerts

    def _is_deduped(self, key: Tuple[str, Tuple[Tuple[str, str], ...]], now: datetime) -> bool:
        last = self.last_alert_at.get(key)
        if not last:
            return False
        return (now - last) < timedelta(seconds=self.dedup_window_seconds)

    def _build_alert(self, rule: Rule, group_key: Tuple[Tuple[str, str], ...], evidence: List[Dict[str, Any]], trigger_event: Event) -> Alert:
        group = _group_dict(group_key)
        # Format alert message safely with known fields.
        fmt = {
            "count": len(evidence),
            "rule_name": rule.name,
            "src_ip": group.get("src_ip") or trigger_event.src_ip or "",
            "user": group.get("user") or trigger_event.user or "",
            "host": group.get("host") or trigger_event.host or "",
            "source": trigger_event.source,
        }
        try:
            message = rule.alert.message.format(**fmt)
        except Exception:
            message = rule.alert.message
        return Alert(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            message=message,
            group=group,
            evidence=evidence[-20:],  # cap evidence size
            count=len(evidence),
            mitre=rule.mitre,
            tags=rule.tags,
            status="new",
        )
