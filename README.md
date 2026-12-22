<p align="center">
  <img src="assets/threat-engine-banner.svg" alt="Threat Engine Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-active-00c853?style=for-the-badge" alt="Status" />
  <img src="https://img.shields.io/badge/python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-local_API-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/detection-YAML_rules-ffb020?style=for-the-badge" alt="YAML Rules" />
  <img src="https://img.shields.io/badge/storage-SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/mode-real--time_watch-blue?style=for-the-badge" alt="Real-time" />
</p>

# Threat Detection Engine (Portfolio / Learning Project)

A small, real-world style **threat detection engine** that turns security events into intelligence.

It **collects** logs, **parses/normalizes** them into a common schema, **enriches** them with threat intel, **detects** suspicious behavior using rules + time windows, and generates **alerts** you can investigate.

> Built for learning and portfolio use. Run only on systems/logs you own or are explicitly authorized to monitor.

## What this project demonstrates

- Log ingestion (on-demand + near-real-time file watching)
- Parsing & normalization (different log formats -> one schema)
- Rule-based detection with sliding time windows
- Simple correlation/grouping (e.g. same `src_ip`)
- Threat-intel enrichment (local IOC list)
- Alerting with evidence (console + JSONL)
- SQLite storage for investigation (`events` + `alerts`)
- Secure-by-default API (localhost bind + API key)

## Architecture (how it works)

```text
Logs (auth.log / app.json.log / API input)
        |
        v
  [1. COLLECT]  file ingest (batch)  OR  file watcher (near-real-time)  OR  POST /ingest/line
        |
        v
  [2. PARSE/NORMALIZE]  JSON/syslog parser -> Event schema
        |
        v
  [3. ENRICH]  local IOC matches (bad IP/user) -> adds context/severity
        |
        v
  [4. DETECT]  YAML rules + sliding window + group_by -> Alert?
        |
        v
  [5. ALERT]  console + data/alerts.jsonl + DB
        |
        v
  [6. INVESTIGATE]  query /events and /alerts (API) or inspect SQLite/JSONL
```

### Normalized event schema

Every event is normalized into fields like:

- `timestamp`, `source`, `host`
- `user`, `src_ip`
- `action`, `status`, `severity`
- `message`, `raw`, `metadata`

This is the key design: **one schema, many log sources, reusable rules**.

## Project structure

```text
threat-engine/
  app/
    main.py                 # CLI entry point
    server.py               # FastAPI app
    config.py               # env-based settings (secure defaults)
    models.py               # Event / Rule / Alert schemas
    pipeline.py             # enrich -> store -> detect -> alert
    parse/                  # log parsers (json, syslog/auth)
    normalize/              # source routing/normalization
    enrich/                 # threat intel (local IOC list)
    detect/                 # rule loader + detection engine
    alert/                  # console + JSONL alert output
    store/                  # SQLite storage
    ingest/                 # on-demand file processor + watcher
    api/                    # API routes + API-key auth
  rules/                    # YAML detection rules
  sample_logs/              # sample logs to test detections
  data/                    # SQLite DB, alerts, IOC list
  tests/                    # pytest tests
  .env.example
  requirements.txt
```

## Setup (Windows / PowerShell)

```powershell
cd "C:\Users\Ananda Krishnan\Documents\Default Project\threat-engine"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create your local config:

```powershell
Copy-Item .env.example .env
# then edit .env and set a long random THREAT_ENGINE_API_KEY
```

> A local `.env` may already exist for development. Never commit `.env`.

## How to run (learn by doing)

### 1) Process sample logs on demand (batch mode)

```powershell
python -m app.main ingest
```

This reads the configured sample logs, parses them, stores events, runs detection rules, and prints alerts.

### 2) View stats

```powershell
python -m app.main stats
```

### 3) Watch logs in near-real-time

```powershell
python -m app.main watch --verbose
```

Then append a new suspicious line to a watched log (in another terminal) and watch an alert fire.

Example (PowerShell, appends a failed login line):

```powershell
Add-Content -Path ".\sample_logs\auth.log" -Value "Dec 21 10:10:01 web01 sshd[2222]: Failed password for invalid user admin from 203.0.113.10 port 5252 ssh2"
```

(Repeat it a few times quickly to trigger the brute-force window rule.)

### 4) Run the API (secure local mode)

```powershell
python -m app.main api
```

The API binds to `127.0.0.1` by default and requires `X-API-Key`.

Example requests (PowerShell):

```powershell
$key = (Get-Content .env | Where-Object { $_ -like 'THREAT_ENGINE_API_KEY=*' }) -replace 'THREAT_ENGINE_API_KEY=',''
$headers = @{ "X-API-Key" = $key }

# health (no auth)
Invoke-RestMethod http://127.0.0.1:8000/health

# stats (auth required)
Invoke-RestMethod http://127.0.0.1:8000/stats -Headers $headers

# ingest a raw log line
$body = @{ line = 'Dec 21 10:20:01 web01 sshd[3333]: Failed password for root from 203.0.113.10 port 6001 ssh2'; source_hint='auth' } | ConvertTo-Json
Invoke-RestMethod -Method Post http://127.0.0.1:8000/ingest/line -Headers $headers -ContentType 'application/json' -Body $body

# list alerts
Invoke-RestMethod "http://127.0.0.1:8000/alerts?limit=20" -Headers $headers
```

## Detection rules (how to think about them)

Rules live in `rules/*.yml`. Example: `AUTH-001` detects 5 failed logins from the same IP within 2 minutes.

Key concepts:
- **match/condition**: which events qualify
- **window + threshold**: how many matching events in a time window
- **group_by**: what to correlate on (e.g. `src_ip`, `user`)
- **severity/MITRE/tags**: context for triage

You can add your own rule by creating a new YAML file in `rules/`.

## Security notes (high-secure defaults)

- **Local-only by default:** binds to `127.0.0.1`.
- **API key required:** API refuses to start without `THREAT_ENGINE_API_KEY`.
- **No hardcoded secrets:** config via `.env` (gitignored).
- **Input limits:** max event size and batch size caps.
- **Safe parsing:** malformed lines are skipped, not executed.
- **Safe DB access:** parameterized SQL (no string-built queries with user data).
- **No dangerous shell execution:** no `shell=True`, no command injection paths.
- **Threat intel is local/offline:** no external calls by default.
- **Recommended next hardening (for real deployments):** TLS/reverse proxy, strong auth (OIDC/mTLS), RBAC, rate limiting, audit logs, tamper-evident storage, secret manager, and run as least-privilege service.

## How to learn & extend (hands-on exercises)

1. **Read the pipeline:** follow one log line through `normalize_line()` -> `enrich()` -> `insert_event()` -> `detect.process_event()` -> `notify()`.
2. **Write a rule:** create a rule that detects 3 `sudo` events by the same user in 10 minutes.
3. **Add a parser:** extend `parse/syslog_parser.py` to extract more fields (e.g. sudo command) and normalize them.
4. **Add enrichment:** map `src_ip` to "internal/external" or add a GeoIP stub.
5. **Improve correlation:** implement a sequence rule (failed logins followed by success) as a new detector type.
6. **Add tests:** write pytest tests for every new rule and parser.
7. **Build a dashboard:** consume `/alerts` and `/events` in a small React UI.

## Testing

```powershell
.\.venv\Scripts\Activate.ps1
pytest -q
```

## Disclaimer

This project is for defensive learning/portfolio use. Do not use it to monitor systems or data without explicit authorization.
