"""SQLite storage for audit events.

Events form a SHA-256 hash chain (each row hashes the previous row's hash
plus its own content), which makes edits or mid-table deletions
detectable via verify_chain(). This is tamper-EVIDENT, not tamper-proof:
someone with write access to the database can rebuild the chain. Protect
the file with filesystem permissions and copy it off-host for real
assurance.
"""

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

_GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    severity    TEXT NOT NULL,
    vid         TEXT,
    pid         TEXT,
    serial      TEXT,
    device_name TEXT,
    device_type TEXT,
    instance_id TEXT,
    details     TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS blocked_devices (
    instance_id TEXT PRIMARY KEY,
    vid         TEXT,
    pid         TEXT,
    serial      TEXT,
    name        TEXT,
    blocked_at  TEXT NOT NULL
);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _compute_hash(prev_hash: str, row: tuple) -> str:
    payload = json.dumps([prev_hash, *row], ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Database:
    def __init__(self, path):
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False,
                                     timeout=15)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()

    # ---------------------------------------------------------- events

    def add_event(self, event_type: str, severity: str = "info",
                  device: Optional[dict] = None,
                  details: Optional[dict] = None,
                  timestamp: Optional[str] = None) -> int:
        device = device or {}
        row = (
            timestamp or utc_now(),
            event_type,
            severity,
            device.get("vid"),
            device.get("pid"),
            device.get("serial"),
            device.get("name"),
            device.get("device_type"),
            device.get("instance_id"),
            json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
        )
        with self._lock:
            # BEGIN IMMEDIATE takes the database write lock first, so a second
            # process (e.g. the monitor and the GUI) cannot read the same
            # "last hash" and fork the chain.
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                last = self._conn.execute(
                    "SELECT hash FROM events ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = last["hash"] if last else _GENESIS
                digest = _compute_hash(prev_hash, row)
                cur = self._conn.execute(
                    "INSERT INTO events (timestamp, event_type, severity, vid,"
                    " pid, serial, device_name, device_type, instance_id,"
                    " details, prev_hash, hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (*row, prev_hash, digest),
                )
                self._conn.commit()
                return cur.lastrowid
            except BaseException:
                self._conn.rollback()
                raise

    def query_events(self, since: Optional[str] = None,
                     until: Optional[str] = None,
                     event_types: Optional[List[str]] = None,
                     limit: Optional[int] = None) -> List[dict]:
        sql = "SELECT * FROM events WHERE 1=1"
        args: list = []
        if since:
            sql += " AND timestamp >= ?"
            args.append(since)
        if until:
            sql += " AND timestamp <= ?"
            args.append(until)
        if event_types:
            sql += f" AND event_type IN ({','.join('?' * len(event_types))})"
            args.extend(event_types)
        sql += " ORDER BY id"
        if limit:
            sql += " LIMIT ?"
            args.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["details"] = json.loads(item["details"] or "{}")
            result.append(item)
        return result

    def recent_events(self, limit: int = 300, after_id: int = 0) -> List[dict]:
        """Newest `limit` events, or every event after `after_id` (oldest first)."""
        with self._lock:
            if after_id:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?",
                    (after_id, int(limit))).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM (SELECT * FROM events ORDER BY id DESC"
                    " LIMIT ?) ORDER BY id", (int(limit),)).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["details"] = json.loads(item["details"] or "{}")
            result.append(item)
        return result

    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Return (ok, id_of_first_bad_row)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id"
            ).fetchall()
        prev = _GENESIS
        for r in rows:
            row = (r["timestamp"], r["event_type"], r["severity"], r["vid"],
                   r["pid"], r["serial"], r["device_name"], r["device_type"],
                   r["instance_id"], r["details"])
            if r["prev_hash"] != prev or r["hash"] != _compute_hash(prev, row):
                return False, r["id"]
            prev = r["hash"]
        return True, None

    # ------------------------------------------------- blocked devices

    def add_blocked(self, instance_id: str, device: dict):
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blocked_devices VALUES (?,?,?,?,?,?)",
                (instance_id, device.get("vid"), device.get("pid"),
                 device.get("serial"), device.get("name"), utc_now()),
            )
            self._conn.commit()

    def remove_blocked(self, instance_id: str):
        with self._lock:
            self._conn.execute(
                "DELETE FROM blocked_devices WHERE instance_id = ?",
                (instance_id,),
            )
            self._conn.commit()

    def list_blocked(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM blocked_devices ORDER BY blocked_at"
            ).fetchall()
        return [dict(r) for r in rows]