"""File activity auditing for USB volumes (uses the `watchdog` package).

Limitations (also in the README's security notes): a filesystem watcher
sees changes that happen ON the USB volume. A file copied from the PC to
the drive shows up as 'created'/'modified' on the drive; reading a file
off the drive to the PC is not detectable this way. Watchers can also
miss events under heavy load, so this is an audit aid, not a guarantee.

"Who": USB drives are normally FAT32/exFAT, which store no file owner, and
a watcher cannot see which process wrote a file. Each event therefore
records the user signed in at the machine at that moment (`user`), plus
the account the monitor runs as (`process_user`) when that differs. This
attributes activity to a session, not to a proven author.

"How much": besides the file-count burst rule, bytes written to each USB
volume are totalled over a sliding window (growth of each file is counted
once, so the many 'modified' events of one copy do not inflate it), and a
single file above a size limit raises its own alert.
"""

import getpass
import os

import hashlib
import threading
import time
from collections import deque
from typing import Callable, Dict, Optional, Set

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


_MB = 1024 * 1024


def _process_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


class FileMonitor:
    USER_CACHE_SECONDS = 5

    def __init__(self, logger: EventLogger, file_auditing: dict,
                 suspicious: dict,
                 user_provider: Optional[Callable[[], str]] = None):
        if Observer is None:
            raise RuntimeError("File auditing needs: pip install watchdog")
        self.logger = logger
        self.hash_files = bool(file_auditing.get("hash_files", False))
        self.hash_max_bytes = int(file_auditing.get("hash_max_mb", 100)) * 1024 * 1024
        self.burst_threshold = int(suspicious.get("burst_threshold", 50))
        self.burst_window = int(suspicious.get("burst_window_seconds", 60))
        self.sensitive_ext = tuple(
            e.lower() for e in suspicious.get("sensitive_extensions", []))
        self.large_file_bytes = int(float(
            suspicious.get("large_file_mb", 500)) * _MB)
        self.volume_threshold_bytes = int(float(
            suspicious.get("volume_threshold_mb", 1024)) * _MB)
        self.volume_window = int(suspicious.get("volume_window_seconds", 300))

        self._user_provider = user_provider or _process_user
        self._process_user = _process_user()
        self._user_cache = ("", -1e9)
        self._state = threading.Lock()   # watchdog uses one thread per volume
        self._sizes: Dict[str, int] = {}             # last size seen per file
        self._written: Dict[str, deque] = {}         # root -> (time, bytes)
        self._last_volume_alert: Dict[str, float] = {}
        self._large_alerted: Set[str] = set()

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

    def current_user(self) -> str:
        user, stamp = self._user_cache
        now = time.monotonic()
        if now - stamp > self.USER_CACHE_SECONDS:
            try:
                user = self._user_provider() or "unknown"
            except Exception:
                user = "unknown"
            self._user_cache = (user, now)
        return user

    def handle(self, root: str, event_type: str, path: str,
               dest: Optional[str] = None):
        now = time.monotonic()
        target = dest or path
        size = None
        if event_type != "file_deleted":
            try:
                size = os.path.getsize(target)
            except OSError:
                size = None

        # Byte accounting runs on EVERY event (before the de-duplication
        # below) so the final size of a growing file is never missed.
        self._account(root, event_type, path, dest, size, now)

        # Writing one file emits many 'modified' events; keep one per 2 s.
        if event_type == "file_modified":
            with self._state:
                if now - self._last_modified.get(path, 0) < 2.0:
                    return
                self._last_modified[path] = now

        details = {"root": root, "path": path, "user": self.current_user()}
        if details["user"] != self._process_user:
            details["process_user"] = self._process_user
        if dest:
            details["dest"] = dest
        if size is not None:
            details["size_bytes"] = size

        if event_type != "file_deleted":
            if self.hash_files and event_type in ("file_created", "file_modified"):
                digest = sha256_of(target, self.hash_max_bytes)
                if digest:
                    details["sha256"] = digest

        self.logger.record(event_type,
                           f"{event_type} | {target} | user={details['user']}",
                           **details)
        self._check_suspicious(root, event_type, target)

    # -------------------------------------------------- data volume

    def _account(self, root, event_type, path, dest, size, now):
        alerts = []
        with self._state:
            if event_type == "file_deleted":
                self._sizes.pop(path, None)
                return
            if event_type == "file_moved":
                # A rename/move on the drive adds no new data.
                previous = self._sizes.pop(path, None)
                if previous is not None and size is not None:
                    self._sizes[dest] = size
                    return
                path = dest
            if size is None:
                return
            grown = max(0, size - self._sizes.get(path, 0))
            self._sizes[path] = max(size, self._sizes.get(path, 0))

            if size >= self.large_file_bytes and path not in self._large_alerted:
                self._large_alerted.add(path)
                alerts.append(("large_file",
                               f"Large file written to USB: {path} "
                               f"({size / _MB:.1f} MB)",
                               {"path": path, "size_bytes": size}))

            if grown:
                window = self._written.setdefault(root, deque())
                window.append((now, grown))
                while window and now - window[0][0] > self.volume_window:
                    window.popleft()
                total = sum(b for _, b in window)
                if (total >= self.volume_threshold_bytes
                        and now - self._last_volume_alert.get(root, -1e9)
                        > self.volume_window):
                    self._last_volume_alert[root] = now
                    alerts.append((
                        "bulk_volume",
                        f"{total / _MB:.1f} MB written to {root} within "
                        f"{self.volume_window}s (possible data exfiltration)",
                        {"bytes": total,
                         "window_seconds": self.volume_window}))

        for reason, message, extra in alerts:   # log outside the lock
            self.logger.record("suspicious_activity", message,
                               severity="alert", reason=reason, root=root,
                               user=self.current_user(), **extra)

    def _check_suspicious(self, root: str, event_type: str, path: str):
        if self.sensitive_ext and path.lower().endswith(self.sensitive_ext):
            self.logger.record(
                "suspicious_activity",
                f"Sensitive file type touched on USB: {path}",
                severity="alert", reason="sensitive_extension",
                root=root, path=path, action=event_type,
                user=self.current_user())

        if event_type not in ("file_created", "file_modified", "file_moved"):
            return
        now = time.monotonic()
        with self._state:
            window = self._activity.setdefault(root, deque())
            window.append(now)
            while window and now - window[0] > self.burst_window:
                window.popleft()
            fire = (len(window) >= self.burst_threshold
                    and now - self._last_burst_alert.get(root, -1e9)
                    > self.burst_window)
            if fire:
                self._last_burst_alert[root] = now
            count = len(window)
        if fire:
            self.logger.record(
                "suspicious_activity",
                f"{count} file writes on {root} within "
                f"{self.burst_window}s (possible bulk copy)",
                severity="alert", reason="burst_activity", root=root,
                count=count, window_seconds=self.burst_window,
                user=self.current_user())