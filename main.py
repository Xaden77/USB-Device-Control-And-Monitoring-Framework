"""USB Device Control & Monitoring Framework - command-line entry point.

Monitoring
    python main.py                      run the monitor (same as `run`)
    python main.py run --mode enforce   override the policy file's mode
    python main.py scan                 list connected devices + verdicts
    python main.py restore              re-enable devices this tool blocked

Emergency: turn off ALL USB storage (needs an Administrator terminal)
    python main.py lockdown on --minutes 30   lock for 30 minutes
    python main.py lockdown on                lock until `lockdown off`
    python main.py lockdown off               lift it now
    python main.py lockdown status

Managing the policy (no file editing needed)
    python main.py allow                pick a connected device to allow
    python main.py allow --serial SN --vid 0781 --pid 5581 --note "my stick"
    python main.py block                pick a connected device to block
    python main.py policy show          show mode, default and all rules
    python main.py policy mode enforce  switch between audit and enforce
    python main.py policy default block block or allow unlisted storage
    python main.py policy remove allow 2   delete rule number 2 (see show)

Records
    python main.py report               write CSV + HTML reports
    python main.py verify-log           check the audit hash chain

Running as a tool
    python main.py gui                  open the desktop window
    python main.py autostart on         start the monitor at every logon
    python main.py autostart off|status (autostart needs an Administrator terminal)

After `pip install -e .` every command above is simply `usbfw ...`.
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from core import paths
from core.event_logger import EventLogger
from core.policy_engine import PolicyEngine, PolicyError
from core.policy_store import PolicyStore
from storage.database import Database

_LIST_NAMES = {"allow": "allowlist", "block": "blocklist"}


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

    for name, text in (("allow", "add a device to the allowlist"),
                       ("block", "add a device to the blocklist")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--vid", help="4-digit hex vendor ID")
        s.add_argument("--pid", help="4-digit hex product ID")
        s.add_argument("--serial", help="device serial number")
        s.add_argument("--note", default="", help="description for the rule")

    pol = sub.add_parser("policy", help="view or change the policy")
    psub = pol.add_subparsers(dest="policy_cmd", required=True)
    psub.add_parser("show", help="show mode, default action and rules")
    m = psub.add_parser("mode", help="set audit or enforce mode")
    m.add_argument("value", choices=["audit", "enforce"])
    d = psub.add_parser("default", help="action for storage with no matching rule")
    d.add_argument("value", choices=["allow", "block"])
    r = psub.add_parser("remove", help="delete a rule by its number")
    r.add_argument("which", choices=["allow", "block"])
    r.add_argument("number", type=int)

    rep = sub.add_parser("report", help="generate reports")
    rep.add_argument("--format", choices=["csv", "html", "both"], default="both")
    rep.add_argument("--since", help="ISO date/time, e.g. 2026-11-01")
    rep.add_argument("--until")
    rep.add_argument("--out", default=str(paths.REPORT_DIR))

    sub.add_parser("verify-log", help="verify audit log integrity")
    sub.add_parser("restore", help="re-enable blocked devices")
    lock = sub.add_parser("lockdown",
                          help="temporarily disable ALL USB storage")
    lock.add_argument("action", choices=["on", "off", "status"])
    lock.add_argument("--minutes", type=int,
                      help="lift automatically after this many minutes")
    lock.add_argument("--keep-connected", action="store_true",
                      help="leave drives that are already plugged in working")
    sub.add_parser("gui", help="open the desktop window")
    auto = sub.add_parser("autostart", help="start the monitor at logon")
    auto.add_argument("action", choices=["on", "off", "status"])
    return p


def load_policy(args):
    if not Path(args.policy).exists():            # first run: write defaults
        store = PolicyStore(args.policy)
        store.save(store.load())
        print(f"First run: created the default policy at {args.policy}")
    try:
        return PolicyEngine.from_file(args.policy)
    except PolicyError as exc:
        raise SystemExit(f"Policy error: {exc}")


# ------------------------------------------------------------ monitoring

def cmd_run(args, db):
    from auditing.file_monitor import FileMonitor
    from core.controller import Controller
    from platforms import get_adapter

    policy = load_policy(args)
    if args.mode:
        policy.mode = args.mode
    # No console when started by the Task Scheduler via pythonw.exe.
    logger = EventLogger(db, paths.LOG_FILE, console=sys.stderr is not None)
    adapter = get_adapter()

    files = None
    if policy.file_auditing.get("enabled", True) and not args.no_file_audit:
        files = FileMonitor(logger, policy.file_auditing, policy.suspicious,
                            user_provider=adapter.current_user)

    Controller(policy, adapter, logger, db, files,
               policy_path=args.policy, mode_override=args.mode).run()


def cmd_scan(args, db):
    from platforms import get_adapter
    policy = load_policy(args)
    adapter = get_adapter()
    print(f"Policy mode: {policy.mode} (scan never blocks anything)\n")
    for number, device in enumerate(_connected(adapter), start=1):
        d = policy.evaluate(device)
        print(f"[{number}] {d.action.upper():5} {device.label()} "
              f"type={device.device_type}")
        print(f"        {d.reason}" + (f" | {d.rule}" if d.rule else ""))


def cmd_restore(args, db):
    from core.controller import Controller
    from platforms import get_adapter
    policy = load_policy(args)
    logger = EventLogger(db, paths.LOG_FILE)
    n = Controller(policy, get_adapter(), logger, db).restore_blocked()
    print(f"Restored {n} device(s).")


def cmd_lockdown(args, db):
    from core.lockdown import StorageLockdown
    from platforms import get_adapter
    lockdown = StorageLockdown(get_adapter(), db,
                               EventLogger(db, paths.LOG_FILE))
    if args.action == "status":
        if lockdown.check_expiry():
            print("The lockdown had expired and has now been lifted.")
        st = lockdown.status()
        if not st["active"]:
            print("USB storage lockdown: OFF")
        else:
            print("USB storage lockdown: ON since " + str(st["since"]) + " UTC"
                  + (f", until {st['until']} UTC" if st["until"]
                     else ", no end time"))
            print(f"Connected disks disabled by it: {st['disabled_disks']}")
        if st["drivers_locked"] is not None:
            print("Storage drivers disabled in the OS: "
                  + ("yes" if st["drivers_locked"] else "no"))
        return
    if args.action == "on":
        ok, message = lockdown.enable(args.minutes,
                                      include_connected=not args.keep_connected)
        if ok and args.minutes:
            print("Note: the lockdown is lifted on time only while the "
                  "monitor runs (or when `lockdown status` is run).")
    else:
        ok, message = lockdown.disable()
    print(message)
    if not ok:
        sys.exit(1)


def cmd_gui(args, db):
    try:
        import gui
    except ModuleNotFoundError as exc:
        if exc.name != "gui":
            raise
        raise SystemExit("The desktop window is not installed: gui.py is "
                         "missing next to main.py.")
    gui.run_gui(args.policy, args.db)


def cmd_autostart(args, db):
    from core import autostart
    ok, message = {"on": autostart.enable, "off": autostart.disable,
                   "status": autostart.status}[args.action]()
    print(message)
    if not ok and args.action != "status":
        sys.exit(1)


# ------------------------------------------------------ policy management

def _connected(adapter):
    return [adapter.identify(d) for d in adapter.list_present_devices()]


def _choose(devices, verb):
    """Show a numbered list and return the devices the user picks."""
    for number, device in enumerate(devices, start=1):
        print(f"  [{number}] {device.label()} type={device.device_type}")
    answer = input(f"Number(s) to {verb} (e.g. 1 or 1,3; blank to cancel): ").strip()
    if not answer:
        return []
    try:
        picks = [int(x) for x in answer.replace(" ", "").split(",") if x]
    except ValueError:
        print("Please enter numbers separated by commas.")
        return []
    if any(not 1 <= n <= len(devices) for n in picks):
        print(f"Choose numbers between 1 and {len(devices)}.")
        return []
    return [devices[n - 1] for n in dict.fromkeys(picks)]


def _after_change(db):
    print("Policy saved. A running monitor picks the change up automatically.")
    blocked = db.list_blocked()
    if blocked:
        print(f"Note: {len(blocked)} device(s) are still blocked from earlier. "
              "Run `python main.py restore`, then re-plug them.")


def _add_rule(args, db, list_key):
    store = PolicyStore(args.policy)
    list_name = _LIST_NAMES[list_key]

    if args.serial or args.vid or args.pid:                   # explicit rule
        added = store.add_rule(list_name, args.vid, args.pid, args.serial,
                               args.note)
        if added:
            print("Rule added.")
            _after_change(db)
        else:
            print("That rule already exists. Nothing changed.")
        return

    from platforms import get_adapter                         # pick from list
    devices = _connected(get_adapter())
    if list_key == "allow":
        usable = [d for d in devices if d.is_storage]
        if not usable:
            raise SystemExit("No USB storage devices are connected. Plug the "
                             "device in and try again (only storage is "
                             "controlled by default).")
        devices = usable
    elif not devices:
        raise SystemExit("No USB devices are connected.")

    chosen = _choose(devices, list_key)
    if not chosen:
        print("Nothing changed.")
        return

    changed = False
    for device in chosen:
        if list_key == "allow" and not device.has_trusted_serial:
            print(f"Skipped {device.label()}: it has no trustworthy serial "
                  "number, so it cannot be allowlisted safely.")
            continue
        serial = device.serial if device.has_trusted_serial else None
        added = store.add_rule(list_name, device.vid, device.pid, serial,
                               args.note or device.name or "")
        print(f"{'Added' if added else 'Already present'}: {device.label()}")
        changed = changed or added
    if changed:
        _after_change(db)


def cmd_allow(args, db):
    _add_rule(args, db, "allow")


def cmd_block(args, db):
    _add_rule(args, db, "block")


def cmd_policy(args, db):
    store = PolicyStore(args.policy)
    action = args.policy_cmd

    if action == "show":
        engine = PolicyEngine(store.load())
        print(f"Mode:           {engine.mode}")
        print(f"Unlisted devices: {engine.default_action}"
              f"  (applies to: {', '.join(sorted(engine.controlled_types))})")
        data = store.load()
        for key, title in (("allowlist", "Allowlist"), ("blocklist", "Blocklist")):
            rules = data.get(key, [])
            print(f"\n{title} ({len(rules)}):")
            if not rules:
                print("  (empty)")
            for number, r in enumerate(rules, start=1):
                print(f"  [{number}] VID:{r.get('vid', '*')} PID:{r.get('pid', '*')} "
                      f"SN:{r.get('serial', '*')}"
                      + (f"  - {r['description']}" if r.get("description") else ""))
        for warning in engine.warnings:
            print(f"\nWarning: {warning}")
    elif action == "mode":
        store.set_mode(args.value)
        print(f"Mode set to {args.value}.")
        if args.value == "enforce":
            print("Blocking needs an Administrator (Windows) / root (Linux) "
                  "terminal. A running monitor switches over automatically.")
    elif action == "default":
        store.set_default_action(args.value)
        print(f"Unlisted storage devices will now be: {args.value}.")
    elif action == "remove":
        removed = store.remove_rule(_LIST_NAMES[args.which], args.number)
        print(f"Removed {args.which}list rule: {removed}")
        _after_change(db)


# ------------------------------------------------------------ records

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


def main():
    args = build_parser().parse_args()
    args.command = args.command or "run"
    if args.command == "run" and not hasattr(args, "mode"):
        args.mode, args.no_file_audit = None, False

    db = Database(args.db)
    handlers = {"run": cmd_run, "scan": cmd_scan, "report": cmd_report,
                "verify-log": cmd_verify, "restore": cmd_restore,
                "allow": cmd_allow, "block": cmd_block, "policy": cmd_policy,
                "gui": cmd_gui, "autostart": cmd_autostart,
                "lockdown": cmd_lockdown}
    try:
        handlers[args.command](args, db)
    except PolicyError as exc:
        raise SystemExit(f"Policy error: {exc}")


if __name__ == "__main__":
    main()