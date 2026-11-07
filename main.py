"""USB Device Control & Monitoring Framework - command-line entry point.

    python main.py                     run the monitor (same as `run`)
    python main.py run --mode enforce  override the policy file's mode
    python main.py scan                list USB devices and policy decisions
    python main.py report              write CSV + HTML reports
    python main.py verify-log          check the audit hash chain
    python main.py restore             re-enable devices this tool blocked
"""

import argparse
import sys
from datetime import datetime

from core import paths
from core.event_logger import EventLogger
from core.policy_engine import PolicyEngine, PolicyError
from storage.database import Database


def build_parser():
    p = argparse.ArgumentParser(prog="usb-framework", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--policy", default=str(paths.POLICY_FILE))
    p.add_argument("--db", default=str(paths.DATABASE_FILE))
    sub = p.add_subparsers(dest="command")

    run = sub.add_parser("run", help="monitor USB devices")
    run.add_argument("--mode", choices=["audit", "enforce"])
    run.add_argument("--no-file-audit", action="store_true")

    sub.add_parser("scan", help="evaluate currently connected devices")

    rep = sub.add_parser("report", help="generate reports")
    rep.add_argument("--format", choices=["csv", "html", "both"], default="both")
    rep.add_argument("--since", help="ISO date/time, e.g. 2026-11-01")
    rep.add_argument("--until")
    rep.add_argument("--out", default=str(paths.REPORT_DIR))

    sub.add_parser("verify-log", help="verify audit log integrity")
    sub.add_parser("restore", help="re-enable blocked devices")
    return p


def load_policy(args):
    try:
        return PolicyEngine.from_file(args.policy)
    except PolicyError as exc:
        raise SystemExit(f"Policy error: {exc}")


def cmd_run(args, db):
    from auditing.file_monitor import FileMonitor
    from core.controller import Controller
    from platforms import get_adapter

    policy = load_policy(args)
    if args.mode:
        policy.mode = args.mode
    logger = EventLogger(db, paths.LOG_FILE)

    files = None
    if policy.file_auditing.get("enabled", True) and not args.no_file_audit:
        files = FileMonitor(logger, policy.file_auditing, policy.suspicious)

    Controller(policy, get_adapter(), logger, db, files).run()


def cmd_scan(args, db):
    from platforms import get_adapter
    policy = load_policy(args)
    adapter = get_adapter()
    print(f"Policy mode: {policy.mode} (scan never blocks anything)\n")
    for device in adapter.list_present_devices():
        device = adapter.identify(device)
        d = policy.evaluate(device)
        print(f"{d.action.upper():5} {device.label()} type={device.device_type}")
        print(f"      {d.reason}" + (f" | {d.rule}" if d.rule else ""))


def cmd_report(args, db):
    from auditing.report_generator import ReportGenerator
    gen = ReportGenerator(db)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = args.out.rstrip("\\/")
    if args.format in ("csv", "both"):
        n = gen.export_csv(f"{out}/usb_events_{stamp}.csv", args.since, args.until)
        print(f"CSV:  {out}/usb_events_{stamp}.csv ({n} events)")
    if args.format in ("html", "both"):
        n = gen.export_html(f"{out}/usb_report_{stamp}.html", args.since, args.until)
        print(f"HTML: {out}/usb_report_{stamp}.html ({n} events)")


def cmd_verify(args, db):
    ok, bad = db.verify_chain()
    if ok:
        print("OK: audit log hash chain is intact.")
    else:
        print(f"FAILED: audit log was altered at or before event id {bad}.")
        sys.exit(2)


def cmd_restore(args, db):
    from core.controller import Controller
    from platforms import get_adapter
    policy = load_policy(args)
    logger = EventLogger(db, paths.LOG_FILE)
    n = Controller(policy, get_adapter(), logger, db).restore_blocked()
    print(f"Restored {n} device(s).")


def main():
    args = build_parser().parse_args()
    args.command = args.command or "run"
    if args.command == "run" and not hasattr(args, "mode"):
        args.mode, args.no_file_audit = None, False

    db = Database(args.db)
    handlers = {"run": cmd_run, "scan": cmd_scan, "report": cmd_report,
                "verify-log": cmd_verify, "restore": cmd_restore}
    handlers[args.command](args, db)


if __name__ == "__main__":
    main()
