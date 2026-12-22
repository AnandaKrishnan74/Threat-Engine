from datetime import datetime, timedelta, timezone

from app.detect.engine import DetectionEngine
from app.models import Event, Rule, RuleMatch, RuleWindow, AlertSpec


def test_bruteforce_rule_triggers():
    rule = Rule(
        id="AUTH-001",
        name="Brute force",
        severity="high",
        match=RuleMatch(source="auth", action="login", status="failed"),
        window=RuleWindow(minutes=2, threshold=3),
        group_by=["src_ip"],
        alert=AlertSpec(message="{count} failed logins from {src_ip}"),
    )
    engine = DetectionEngine([rule], dedup_window_seconds=300)
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    alerts = []
    for i in range(3):
        evt = Event(
            timestamp=base + timedelta(seconds=i * 10),
            source="auth",
            host="web01",
            user="admin",
            src_ip="203.0.113.10",
            action="login",
            status="failed",
            message="Failed password",
            raw="...",
        )
        alerts.extend(engine.process_event(evt))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "AUTH-001"
    assert alert.count == 3
    assert alert.group["src_ip"] == "203.0.113.10"


def test_non_matching_event_does_not_trigger():
    rule = Rule(
        id="AUTH-001",
        name="Brute force",
        severity="high",
        match=RuleMatch(source="auth", action="login", status="failed"),
        window=RuleWindow(minutes=2, threshold=3),
        group_by=["src_ip"],
    )
    engine = DetectionEngine([rule])
    evt = Event(source="auth", action="login", status="success", src_ip="1.2.3.4", message="ok", raw="ok")
    assert engine.process_event(evt) == []
