"""File activity auditing for USB volumes (uses the `watchdog` package).

Limitations (also in the README's security notes): a filesystem watcher
sees changes that happen ON the USB volume. A file copied from the PC to
the drive shows up as 'created'/'modified' on the drive; reading a file
off the drive to the PC is not detectable this way. Watchers can also
miss events under heavy load, so this is an audit aid, not a guarantee.
"""

import hashlib
import threading
import time
from collections import deque
from typing import Dict, Optional, Set

from core.event_logger import EventLogger

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover
    Observer = None
    FileSystemEventHandler = object


def sha256_of(path: str, max_bytes: int) -> Optional[str]:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            if handle.tell() > max_bytes:
                return None
            handle.seek(0)
            digest = hashlib.sha256()
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
            return digest.hexdigest()
    except OSError:
        return None


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: "FileMonitor", root: str):
        self.monitor = monitor
        self.root = root

    def on_created(self, event):
        if not event.is_directory:
            self.monitor.handle(self.root, "file_created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.monitor.handle(self.root, "file_modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.monitor.handle(self.root, "file_deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.monitor.handle(self.root, "file_moved", event.src_path,
                                dest=event.dest_path)


class FileMonitor:
    def __init__(self, logger: EventLogger, file_auditing: dict,
                 suspicious: dict):
        if Observer is None:
            raise RuntimeError("File auditing needs: pip install watchdog")
        self.logger = logger
        self.hash_files = bool(file_auditing.get("hash_files", False))
        self.hash_max_bytes = int(file_auditing.get("hash_max_mb", 100)) * 1024 * 1024
        self.burst_threshold = int(suspicious.get("burst_threshold", 50))
        self.burst_window = int(suspicious.get("burst_window_seconds", 60))
        self.sensitive_ext = tuple(
            e.lower() for e in suspicious.get("sensitive_extensions", []))

        self._observer = Observer()
        self._observer.start()
        self._watches: Dict[str, object] = {}
        self._lock = threading.Lock()
        self._activity: Dict[str, deque] = {}
        self._last_burst_alert: Dict[str, float] = {}
        self._last_modified: Dict[str, float] = {}

    # ----------------------------------------------------- watch mgmt

    def sync(self, roots: Set[str]):
        """Watch exactly `roots`; stop watching anything else."""
        with self._lock:
            for root in list(self._watches):
                if root not in roots:
                    self._observer.unschedule(self._watches.pop(root))
                    self.logger.record("file_watch_stopped",
                                       f"Stopped watching {root}", root=root)
            for root in roots:
                if root not in self._watches:
                    self._watches[root] = self._observer.schedule(
                        _Handler(self, root), root, recursive=True)
                    self.logger.record("file_watch_started",
                                       f"Watching USB volume {root}", root=root)

    def stop(self):
        self._observer.stop()
        self._observer.join(timeout=5)

    # --------------------------------------------------- event intake

    def handle(self, root: str, event_type: str, path: str,
               dest: Optional[str] = None):
        now = time.monotonic()

        # Writing one file emits many 'modified' events; keep one per 2 s.
        if event_type == "file_modified":
            if now - self._last_modified.get(path, 0) < 2.0:
                return
            self._last_modified[path] = now

        details = {"root": root, "path": path}
        if dest:
            details["dest"] = dest
        target = dest or path

        if event_type != "file_deleted":
            try:
                import os
                details["size_bytes"] = os.path.getsize(target)
            except OSError:
                pass
            if self.hash_files and event_type in ("file_created", "file_modified"):
                digest = sha256_of(target, self.hash_max_bytes)
                if digest:
                    details["sha256"] = digest

        self.logger.record(event_type, f"{event_type} | {target}", **details)
        self._check_suspicious(root, event_type, target)

    def _check_suspicious(self, root: str, event_type: str, path: str):
        if self.sensitive_ext and path.lower().endswith(self.sensitive_ext):
            self.logger.record(
                "suspicious_activity",
                f"Sensitive file type touched on USB: {path}",
                severity="alert", reason="sensitive_extension",
                root=root, path=path, action=event_type)

        if event_type not in ("file_created", "file_modified", "file_moved"):
            return
        now = time.monotonic()
        window = self._activity.setdefault(root, deque())
        window.append(now)
        while window and now - window[0] > self.burst_window:
            window.popleft()
        if (len(window) >= self.burst_threshold
                and now - self._last_burst_alert.get(root, -1e9) > self.burst_window):
            self._last_burst_alert[root] = now
            self.logger.record(
                "suspicious_activity",
                f"{len(window)} file writes on {root} within "
                f"{self.burst_window}s (possible bulk copy)",
                severity="alert", reason="burst_activity",
                root=root, count=len(window), window_seconds=self.burst_window)
