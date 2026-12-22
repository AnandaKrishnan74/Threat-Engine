from app.normalize.normalizer import normalize_line


def test_parse_json_line():
    line = '{"timestamp":"2026-12-21T10:01:10Z","source":"app","host":"api01","user":"u1","src_ip":"203.0.113.10","action":"api_access","status":"failed","message":"POST /login 401"}'
    evt = normalize_line(line, source_hint="auto")
    assert evt is not None
    assert evt.source == "app"
    assert evt.user == "u1"
    assert evt.src_ip == "203.0.113.10"
    assert evt.action == "api_access"
    assert evt.status == "failed"


def test_parse_syslog_failed_login():
    line = "Jan 10 06:21:15 web01 sshd[1208]: Failed password for invalid user admin from 203.0.113.10 port 4242 ssh2"
    evt = normalize_line(line, source_hint="auto")
    assert evt is not None
    assert evt.source == "auth"
    assert evt.host == "web01"
    assert evt.user == "admin"
    assert evt.src_ip == "203.0.113.10"
    assert evt.action == "login"
    assert evt.status == "failed"
