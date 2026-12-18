"""CSV and HTML reports built from the audit database."""

import csv
import html
from collections import Counter
from pathlib import Path
from typing import List, Optional

from storage.database import Database, utc_now

CSV_COLUMNS = ["id", "timestamp", "event_type", "severity", "vid", "pid",
               "serial", "device_name", "device_type", "instance_id",
               "message", "details"]

_FILE_EVENTS = ("file_created", "file_modified", "file_deleted", "file_moved")


def _csv_safe(value):
    """Neutralise spreadsheet formula injection (=, +, -, @ prefixes).

    Serial numbers and file names come from untrusted devices.
    """
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


class ReportGenerator:
    def __init__(self, database: Database):
        self.db = database

    def export_csv(self, path, since: Optional[str] = None,
                   until: Optional[str] = None) -> int:
        events = self.db.query_events(since=since, until=until)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(CSV_COLUMNS)
            for e in events:
                details = dict(e["details"])
                message = details.pop("message", "")
                writer.writerow([_csv_safe(v) for v in (
                    e["id"], e["timestamp"], e["event_type"], e["severity"],
                    e["vid"], e["pid"], e["serial"], e["device_name"],
                    e["device_type"], e["instance_id"], message,
                    ", ".join(f"{k}={v}" for k, v in sorted(details.items())),
                )])
        return len(events)

    # ------------------------------------------------------------ html

    def summarize(self, events: List[dict]) -> dict:
        types = Counter(e["event_type"] for e in events)
        devices = {}
        for e in events:
            if e["event_type"] != "device_connected":
                continue
            key = (e["vid"], e["pid"], e["serial"])
            item = devices.setdefault(key, {
                "vid": e["vid"], "pid": e["pid"], "serial": e["serial"],
                "name": e["device_name"], "type": e["device_type"],
                "first_seen": e["timestamp"], "last_seen": e["timestamp"],
                "count": 0})
            item["last_seen"] = e["timestamp"]
            item["count"] += 1
        return {"types": types, "devices": list(devices.values())}

    def export_html(self, path, since: Optional[str] = None,
                    until: Optional[str] = None,
                    max_file_rows: int = 500) -> int:
        events = self.db.query_events(since=since, until=until)
        summary = self.summarize(events)
        chain_ok, bad_id = self.db.verify_chain()
        esc = html.escape

        def cell(v):
            return f"<td>{esc('' if v is None else str(v))}</td>"

        def table(headers, rows):
            if not rows:
                return "<p class='muted'>None recorded.</p>"
            head = "".join(f"<th>{esc(h)}</th>" for h in headers)
            body = "".join("<tr>" + "".join(cell(c) for c in r) + "</tr>"
                           for r in rows)
            return (f"<div class='scroll'><table><thead><tr>{head}</tr></thead>"
                    f"<tbody>{body}</tbody></table></div>")

        def msg(e):
            return e["details"].get("message", "")

        t = summary["types"]
        cards = [
            ("Devices connected", t.get("device_connected", 0)),
            ("Unauthorized attempts", t.get("unauthorized_attempt", 0)),
            ("Enforcement actions", t.get("enforcement_action", 0)),
            ("Spoofing / BadUSB alerts", t.get("suspicious_device", 0)),
            ("Suspicious activity", t.get("suspicious_activity", 0)),
            ("File events", sum(t.get(k, 0) for k in _FILE_EVENTS)),
        ]
        cards_html = "".join(
            f"<div class='card'><div class='n'>{n}</div><div>{esc(label)}</div></div>"
            for label, n in cards)

        pick = lambda *kinds: [e for e in events if e["event_type"] in kinds]
        file_rows = pick(*_FILE_EVENTS)
        integrity = ("Audit log hash chain verified." if chain_ok else
                     f"WARNING: audit log integrity check FAILED at event id {bad_id}.")

        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>USB Security Report</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1b1f23}}
h1{{margin-bottom:.2rem}} h2{{margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}}
.card{{border:1px solid #d0d7de;border-radius:8px;padding:1rem 1.5rem;min-width:9rem}}
.n{{font-size:2rem;font-weight:600}}
table{{border-collapse:collapse;width:100%;font-size:.85rem}}
th,td{{border:1px solid #d0d7de;padding:.35rem .6rem;text-align:left;vertical-align:top}}
th{{background:#f6f8fa}} .scroll{{overflow-x:auto}} .muted{{color:#6e7781}}
.bad{{color:#b42318;font-weight:600}} .ok{{color:#1a7f37}}
</style></head><body>
<h1>USB Security Report</h1>
<p class="muted">Generated {esc(utc_now())} UTC &middot; {len(events)} events
{('&middot; from ' + esc(since)) if since else ''} {('&middot; until ' + esc(until)) if until else ''}</p>
<p class="{'ok' if chain_ok else 'bad'}">{esc(integrity)}</p>
<div class="cards">{cards_html}</div>

<h2>Device inventory</h2>
{table(["VID", "PID", "Serial", "Name", "Type", "First seen", "Last seen", "Times connected"],
       [[d["vid"], d["pid"], d["serial"], d["name"], d["type"],
         d["first_seen"], d["last_seen"], d["count"]] for d in summary["devices"]])}

<h2>Unauthorized device attempts</h2>
{table(["Time", "VID", "PID", "Serial", "Name", "Detail"],
       [[e["timestamp"], e["vid"], e["pid"], e["serial"], e["device_name"], msg(e)]
        for e in pick("unauthorized_attempt")])}

<h2>Spoofing and BadUSB indicators</h2>
{table(["Time", "Indicator", "VID", "PID", "Serial", "Detail"],
       [[e["timestamp"], e["details"].get("reason"), e["vid"], e["pid"],
         e["serial"], msg(e)] for e in pick("suspicious_device")])}

<h2>Enforcement actions</h2>
{table(["Time", "Severity", "Name", "Detail"],
       [[e["timestamp"], e["severity"], e["device_name"], msg(e)]
        for e in pick("enforcement_action", "enforcement_error",
                      "enforcement_skipped", "storage_lockdown",
                      "lockdown_blocked")])}

<h2>Suspicious activity</h2>
{table(["Time", "Reason", "User", "Detail"],
       [[e["timestamp"], e["details"].get("reason"), e["details"].get("user"),
         msg(e)] for e in pick("suspicious_activity")])}

<h2>File activity {('(latest ' + str(max_file_rows) + ' of ' + str(len(file_rows)) + ')') if len(file_rows) > max_file_rows else ''}</h2>
{table(["Time", "Action", "User", "Path", "Size (bytes)", "SHA-256"],
       [[e["timestamp"], e["event_type"], e["details"].get("user"),
         e["details"].get("dest") or e["details"].get("path"),
         e["details"].get("size_bytes"), e["details"].get("sha256")]
        for e in file_rows[-max_file_rows:]])}
</body></html>"""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(doc, encoding="utf-8")
        return len(events)