from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Dict

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.models import Event
from app.normalize.normalizer import normalize_line
from app.ingest.file_processor import _source_hint_for_path


class _TailHandler(FileSystemEventHandler):
    def __init__(self, paths: Dict[Path, int], on_event: Callable[[Event], None], max_bytes: int = 65536):
        super().__init__()
        self.offsets = dict(paths)  # path -> byte offset
        self.on_event = on_event
        self.max_bytes = max_bytes

    def on_modified(self, event):
        if event.is_directory:
            return
        self._read_new_lines(Path(event.src_path))

    def on_created(self, event):
        if event.is_directory:
            return
        p = Path(event.src_path)
        self.offsets.setdefault(p, 0)
        self._read_new_lines(p)

    def _read_new_lines(self, path: Path) -> None:
        # Only track files we were asked to watch (or new files in watched dirs handled by caller).
        if path not in self.offsets:
            # allow same-name match (Windows path normalization)
            matches = [p for p in self.offsets if str(p).lower() == str(path).lower()]
            if not matches:
                return
            path = matches[0]

        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return
        offset = self.offsets.get(path, 0)
        if size < offset:
            # file rotated/truncated
            offset = 0
        if size == offset:
            return

        hint = _source_hint_for_path(path)
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            f.seek(offset)
            for line in f:
                if len(line.encode("utf-8", errors="ignore")) > self.max_bytes:
                    continue
                evt = normalize_line(line, source_hint=hint)
                if evt is None:
                    continue
                evt.metadata.setdefault("ingest_file", str(path))
                evt.metadata.setdefault("ingest_mode", "watch")
                self.on_event(evt)
            self.offsets[path] = f.tell()


def watch_paths(paths: list[str | Path], on_event: Callable[[Event], None], max_bytes: int = 65536, poll_interval: float = 1.0) -> None:
    """Watch log files for appended lines (near-real-time).

    This uses watchdog for file change notifications and keeps a byte offset per file.
    Press Ctrl+C to stop.
    """
    file_paths = [Path(p).resolve() for p in paths]
    # Initialize offsets at end-of-file so we only process NEW lines.
    offsets: Dict[Path, int] = {}
    for p in file_paths:
        if p.exists() and p.is_file():
            offsets[p] = p.stat().st_size
        else:
            offsets[p] = 0

    handler = _TailHandler(offsets, on_event=on_event, max_bytes=max_bytes)
    observer = Observer()
    watched_dirs = sorted({p.parent for p in file_paths})
    for d in watched_dirs:
        d.mkdir(parents=True, exist_ok=True)
        observer.schedule(handler, str(d), recursive=False)

    observer.start()
    print(f"[watch] Watching {len(file_paths)} file(s). Press Ctrl+C to stop.")
    for p in file_paths:
        print(f"  - {p}")
    try:
        while True:
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[watch] Stopping...")
    finally:
        observer.stop()
        observer.join()
