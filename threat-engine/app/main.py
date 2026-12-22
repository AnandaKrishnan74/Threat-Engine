from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from app.config import get_settings
from app.ingest.file_processor import process_file
from app.ingest.watcher import watch_paths
from app.pipeline import build_runtime, handle_event
from app.store.db import get_stats


def cmd_api(args: argparse.Namespace) -> None:
    settings = get_settings()
    host = args.host or settings.host
    port = args.port or settings.port

    # Secure default: warn if binding broadly.
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"[warn] Binding to {host} exposes the API on the network. Use only in trusted environments.")

    if not settings.api_key or settings.api_key == "change-me-to-a-long-random-secret":
        print("[error] THREAT_ENGINE_API_KEY is not set to a strong value.")
        print("        Create a .env from .env.example and set THREAT_ENGINE_API_KEY before running the API.")
        sys.exit(1)

    uvicorn.run("app.server:app", host=host, port=port, reload=False, log_level=settings.log_level.lower())


def _runtime_from_settings():
    settings = get_settings()
    return settings, build_runtime(settings)


def cmd_ingest(args: argparse.Namespace) -> None:
    settings, runtime = _runtime_from_settings()
    paths = args.paths or [str(p) for p in settings.log_path_list()]
    total = {"lines": 0, "parsed": 0, "skipped": 0, "alerts": 0}
    for p in paths:
        print(f"[ingest] Processing {p}")
        stats = process_file(
            p,
            on_event=lambda evt, r=runtime, t=total: t.__setitem__("alerts", t["alerts"] + len(handle_event(r, evt))),
            source_hint=args.source,
            max_bytes=settings.max_event_bytes,
        )
        for k in ("lines", "parsed", "skipped"):
            total[k] += stats[k]
        print(f"         lines={stats['lines']} parsed={stats['parsed']} skipped={stats['skipped']}")
    print(f"[ingest] Done. total_lines={total['lines']} parsed={total['parsed']} skipped={total['skipped']} alerts={total['alerts']}")


def cmd_watch(args: argparse.Namespace) -> None:
    settings, runtime = _runtime_from_settings()
    paths = args.paths or [str(p) for p in settings.log_path_list()]
    # Ensure files exist so users understand what's being watched
    for p in paths:
        Path(p).parent.mkdir(parents=True, exist_ok=True)
        if not Path(p).exists():
            Path(p).touch()
            print(f"[watch] Created empty log file: {p}")

    def on_event(evt):
        alerts = handle_event(runtime, evt)
        # alerts are already notified by pipeline; print a short trace for learning
        if args.verbose:
            print(f"[event] {evt.source} {evt.action} {evt.status} user={evt.user} ip={evt.src_ip} msg={evt.message[:80]}")

    watch_paths(paths, on_event=on_event, max_bytes=settings.max_event_bytes, poll_interval=args.interval)


def cmd_stats(_: argparse.Namespace) -> None:
    settings = get_settings()
    runtime = build_runtime(settings)
    print(json.dumps(get_stats(runtime.conn), indent=2))


def cmd_init_db(_: argparse.Namespace) -> None:
    settings = get_settings()
    runtime = build_runtime(settings)
    print(f"[ok] Database initialized at {settings.resolve(settings.db_path)}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="threat-engine", description="Threat Detection Engine - turn security events into intelligence")
    sub = p.add_subparsers(dest="command", required=True)

    api = sub.add_parser("api", help="Run the API server (secure local default)")
    api.add_argument("--host", default=None)
    api.add_argument("--port", type=int, default=None)
    api.set_defaults(func=cmd_api)

    ingest = sub.add_parser("ingest", help="Process log file(s) on demand")
    ingest.add_argument("paths", nargs="*", help="Log file paths (defaults to configured THREAT_ENGINE_LOG_PATHS)")
    ingest.add_argument("--source", default="auto", help="Source hint: auto|json|auth|syslog|firewall")
    ingest.set_defaults(func=cmd_ingest)

    watch = sub.add_parser("watch", help="Watch log file(s) in near-real-time")
    watch.add_argument("paths", nargs="*", help="Log file paths (defaults to configured THREAT_ENGINE_LOG_PATHS)")
    watch.add_argument("--interval", type=float, default=1.0, help="Poll interval seconds")
    watch.add_argument("--verbose", action="store_true", help="Print parsed events")
    watch.set_defaults(func=cmd_watch)

    stats = sub.add_parser("stats", help="Show event/alert counts")
    stats.set_defaults(func=cmd_stats)

    initdb = sub.add_parser("init-db", help="Initialize the SQLite database")
    initdb.set_defaults(func=cmd_init_db)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
