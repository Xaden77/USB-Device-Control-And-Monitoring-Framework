"""Desktop window for the USB framework.   Start it with:  python gui.py

It is a thin layer over the same code the command line uses: every action
below calls PolicyStore / the platform adapter / the database, so the GUI and
`main.py` can never disagree. Blocking needs an Administrator (Windows) or
root (Linux) session, so start the GUI that way if you want to use enforce
mode from here.
"""

import argparse
import queue
import subprocess
import sys
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from core import paths
from core.device_model import USBDevice
from core.event_logger import EventLogger
from core.policy_engine import Decision, PolicyEngine, PolicyError
from core.policy_store import PolicyStore
from storage.database import Database

try:
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk
except ImportError:                                   # pragma: no cover
    tk = ttk = messagebox = simpledialog = None

PROJECT_DIR = Path(__file__).resolve().parent


def _default_adapter():
    from platforms import get_adapter
    return get_adapter()


# =====================================================================
# Backend: everything the window does, with no GUI code (unit-tested)
# =====================================================================

class Backend:
    def __init__(self, policy_path, db_path, adapter_factory=None):
        self.policy_path = str(policy_path)
        self.db_path = str(db_path)
        self.store = PolicyStore(self.policy_path)
        self.db = Database(self.db_path)
        self._adapter_factory = adapter_factory or _default_adapter
        self._adapter = None
        self._monitor: Optional[subprocess.Popen] = None

    # ------------------------------------------------------ plumbing

    def adapter(self):
        if self._adapter is None:
            self._adapter = self._adapter_factory()
        return self._adapter

    def engine(self) -> PolicyEngine:
        return PolicyEngine(self.store.load())

    def is_admin(self) -> bool:
        try:
            return bool(self.adapter().is_privileged())
        except SystemExit:
            return False

    # -------------------------------------------------------- policy

    def snapshot(self) -> dict:
        data = self.store.load()
        engine = PolicyEngine(data)
        return {
            "mode": engine.mode,
            "default": engine.default_action,
            "allow": list(data.get("allowlist", [])),
            "block": list(data.get("blocklist", [])),
            "warnings": list(engine.warnings),
            "blocked_devices": len(self.db.list_blocked()),
        }

    def devices(self) -> List[Tuple[USBDevice, Decision]]:
        """Connected devices with the verdict the current policy gives them.
        Slow (PowerShell / sysfs), so the window calls it in a thread."""
        adapter, engine = self.adapter(), self.engine()
        result = []
        for device in adapter.list_present_devices():
            device = adapter.identify(device)
            result.append((device, engine.evaluate(device)))
        return result

    def allow(self, device: USBDevice) -> str:
        if not device.has_trusted_serial:
            raise PolicyError("This device has no trustworthy serial number, "
                              "so it cannot be allowlisted safely.")
        added = self.store.add_rule("allowlist", device.vid, device.pid,
                                    device.serial, device.name or "")
        return (f"Allowed {device.name or device.vid}." if added
                else "That device is already on the allowlist.")

    def block(self, device: USBDevice) -> str:
        serial = device.serial if device.has_trusted_serial else None
        added = self.store.add_rule("blocklist", device.vid, device.pid,
                                    serial, device.name or "")
        return (f"Blocklisted {device.name or device.vid}." if added
                else "That device is already on the blocklist.")

    def remove_rule(self, which: str, number: int) -> dict:
        return self.store.remove_rule(
            "allowlist" if which == "allow" else "blocklist", number)

    def set_mode(self, mode: str) -> None:
        self.store.set_mode(mode)

    def set_default(self, action: str) -> None:
        self.store.set_default_action(action)

    # ------------------------------------------------ records / actions

    def events(self, after_id: int = 0, limit: int = 300) -> List[dict]:
        return self.db.recent_events(limit=limit, after_id=after_id)

    def verify(self):
        return self.db.verify_chain()

    def restore(self) -> int:
        from core.controller import Controller
        logger = EventLogger(self.db, paths.LOG_FILE, console=False)
        return Controller(self.engine(), self.adapter(), logger,
                          self.db).restore_blocked()

    def make_report(self) -> Path:
        from auditing.report_generator import ReportGenerator
        paths.REPORT_DIR.mkdir(parents=True, exist_ok=True)
        target = paths.REPORT_DIR / (
            f"usb_report_{datetime.now():%Y%m%d_%H%M%S}.html")
        ReportGenerator(self.db).export_html(target)
        return target

    # ------------------------------------------------------ lockdown

    def _lockdown(self):
        from core.lockdown import StorageLockdown
        return StorageLockdown(self.adapter(), self.db,
                               EventLogger(self.db, paths.LOG_FILE,
                                           console=False))

    def lockdown_on(self, minutes: Optional[int]) -> str:
        ok, message = self._lockdown().enable(minutes or None)
        if not ok:
            raise RuntimeError(message)
        return message

    def lockdown_off(self) -> str:
        ok, message = self._lockdown().disable()
        if not ok:
            raise RuntimeError(message)
        return message

    def lockdown_summary(self) -> str:
        """Cheap (database only), so the window can call it every tick."""
        if self.db.get_setting("lockdown_active") != "1":
            return ""
        until = self.db.get_setting("lockdown_until")
        return ("USB STORAGE LOCKDOWN ON"
                + (f" until {until[11:16]} UTC" if until else ""))

    # ------------------------------------------------------- monitor
    # The monitor runs as its own process (`main.py run`), so closing or
    # crashing the window never leaves protection half-stopped, and it
    # inherits this process's Administrator/root rights.

    def monitor_running(self) -> bool:
        return self._monitor is not None and self._monitor.poll() is None

    def monitor_exit_code(self) -> Optional[int]:
        return None if self._monitor is None else self._monitor.poll()

    def start_monitor(self) -> bool:
        if self.monitor_running():
            return False
        paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(paths.LOG_DIR / "monitor_errors.log", "a",
                  encoding="utf-8") as err:
            self._monitor = subprocess.Popen(
                self.monitor_command_line(),
                stdout=subprocess.DEVNULL, stderr=err,
                cwd=str(paths.PROJECT_ROOT),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return True

    def monitor_command_line(self) -> List[str]:
        """How to start `run` as a separate process.

        From source: python main.py ... run. From a packaged .exe there is
        no Python or main.py, so the exe itself is started with `run`
        (usbfw.exe and usbfw-gui.exe both accept CLI arguments).
        """
        args = ["--policy", self.policy_path, "--db", self.db_path, "run"]
        if getattr(sys, "frozen", False):
            return [sys.executable] + args
        return [sys.executable, str(PROJECT_DIR / "main.py")] + args

    def stop_monitor(self) -> bool:
        proc = self._monitor
        if proc is None or proc.poll() is not None:
            self._monitor = None
            return False
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        self._monitor = None
        EventLogger(self.db, paths.LOG_FILE, console=False).record(
            "monitor_stopped", "USB monitor stopped from the GUI")
        return True


# =====================================================================
# Window
# =====================================================================

_OK, _BAD, _WARN = "#1a7f37", "#b42318", "#b45309"


def _clear(tree):
    for item in tree.get_children():
        tree.delete(item)


def _tree(parent, columns, widths, height=10):
    """A Treeview with a vertical scrollbar. columns = [(id, heading)]."""
    frame = ttk.Frame(parent)
    tree = ttk.Treeview(frame, columns=[c for c, _ in columns],
                        show="headings", selectmode="browse", height=height)
    for (cid, heading), width in zip(columns, widths):
        tree.heading(cid, text=heading)
        tree.column(cid, width=width, anchor="w")
    bar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=bar.set)
    tree.pack(side="left", fill="both", expand=True)
    bar.pack(side="right", fill="y")
    return frame, tree


class App:
    def __init__(self, root, backend: Backend):
        self.root, self.b = root, backend
        self._results: "queue.Queue" = queue.Queue()
        self._devices: List[Tuple[USBDevice, Decision]] = []
        self._last_event_id = 0
        self._closing = False

        root.title("USB Device Control & Monitoring")
        root.geometry("1020x660")
        root.minsize(860, 540)

        self.status_var = tk.StringVar(value="Ready.")
        self.mode_var = tk.StringVar(value="audit")
        self.default_var = tk.StringVar(value="block")
        self.monitor_var = tk.StringVar(value="Monitor: stopped")
        self.lockdown_var = tk.StringVar(value="")

        self._build()
        self.refresh_policy()
        self.refresh_devices()
        self._poll()
        self._tick()
        root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ----------------------------------------------------------- layout

    def _build(self):
        head = ttk.Frame(self.root, padding=(10, 8))
        head.pack(fill="x")
        admin = "yes" if self.b.is_admin() else "no (blocking will not work)"
        ttk.Label(head, text=f"Administrator / root: {admin}").pack(side="left")
        ttk.Label(head, textvariable=self.monitor_var).pack(side="right")
        ttk.Label(head, textvariable=self.lockdown_var, foreground=_BAD,
                  padding=(0, 0, 16, 0)).pack(side="right")

        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=4)
        self._build_devices_tab()
        self._build_policy_tab()
        self._build_activity_tab()

        ttk.Label(self.root, textvariable=self.status_var, anchor="w",
                  padding=(10, 4)).pack(fill="x")

    def _build_devices_tab(self):
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="Devices")

        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 6))
        self.refresh_btn = ttk.Button(bar, text="Refresh",
                                      command=self.refresh_devices)
        self.refresh_btn.pack(side="left")
        ttk.Button(bar, text="Allow selected",
                   command=self.on_allow).pack(side="left", padx=6)
        ttk.Button(bar, text="Block selected",
                   command=self.on_block).pack(side="left")

        cols = [("verdict", "Verdict"), ("name", "Name"), ("vid", "VID"),
                ("pid", "PID"), ("serial", "Serial"), ("type", "Type")]
        frame, self.dev_tree = _tree(tab, cols, [70, 250, 60, 60, 380, 70])
        frame.pack(fill="both", expand=True)
        self.dev_tree.tag_configure("allow", foreground=_OK)
        self.dev_tree.tag_configure("block", foreground=_BAD)

        ttk.Label(tab, wraplength=900, padding=(0, 6), text=(
            "Only USB storage is controlled. Devices without a trustworthy "
            "serial number cannot be allowlisted, because their identity could "
            "be copied by another device.")).pack(fill="x")

    def _build_policy_tab(self):
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="Policy")

        opts = ttk.Frame(tab)
        opts.pack(fill="x")
        modes = ttk.LabelFrame(opts, text="Mode", padding=8)
        modes.pack(side="left", padx=(0, 10))
        for value, text in (("audit", "Audit (log only)"),
                            ("enforce", "Enforce (block)")):
            ttk.Radiobutton(modes, text=text, value=value,
                            variable=self.mode_var,
                            command=self.on_mode).pack(anchor="w")
        defaults = ttk.LabelFrame(opts, text="Storage that matches no rule",
                                  padding=8)
        defaults.pack(side="left")
        for value, text in (("block", "Block it"), ("allow", "Allow it")):
            ttk.Radiobutton(defaults, text=text, value=value,
                            variable=self.default_var,
                            command=self.on_default).pack(anchor="w")

        lists = ttk.Frame(tab)
        lists.pack(fill="both", expand=True, pady=8)
        cols = [("n", "#"), ("vid", "VID"), ("pid", "PID"),
                ("serial", "Serial"), ("note", "Note")]
        self.allow_tree = self._rule_list(lists, "Allowlist", cols, "allow")
        self.block_tree = self._rule_list(lists, "Blocklist", cols, "block")

        self.warn_label = ttk.Label(tab, foreground=_WARN, wraplength=900)
        self.warn_label.pack(fill="x")

    def _rule_list(self, parent, title, cols, which):
        box = ttk.LabelFrame(parent, text=title, padding=6)
        box.pack(side="left", fill="both", expand=True, padx=4)
        frame, tree = _tree(box, cols, [30, 50, 50, 180, 120], height=8)
        frame.pack(fill="both", expand=True)
        ttk.Button(box, text="Remove selected",
                   command=lambda: self.on_remove(which)).pack(pady=(6, 0),
                                                               anchor="w")
        return tree

    def _build_activity_tab(self):
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="Activity")

        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 6))
        self.start_btn = ttk.Button(bar, text="Start monitor",
                                    command=self.on_start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(bar, text="Stop monitor",
                                   command=self.on_stop)
        self.stop_btn.pack(side="left", padx=6)
        ttk.Button(bar, text="Restore blocked devices",
                   command=self.on_restore).pack(side="left", padx=(12, 6))
        ttk.Button(bar, text="Make report",
                   command=self.on_report).pack(side="left")
        ttk.Button(bar, text="Verify log",
                   command=self.on_verify).pack(side="left", padx=6)
        ttk.Button(bar, text="Lift lockdown",
                   command=self.on_lockdown_off).pack(side="right")
        ttk.Button(bar, text="Lock ALL USB storage...",
                   command=self.on_lockdown_on).pack(side="right", padx=6)

        cols = [("time", "Time (UTC)"), ("type", "Event"),
                ("sev", "Level"), ("msg", "Details")]
        frame, self.act_tree = _tree(tab, cols, [150, 170, 70, 560], height=16)
        frame.pack(fill="both", expand=True)
        self.act_tree.tag_configure("warning", foreground=_WARN)
        self.act_tree.tag_configure("alert", foreground=_BAD)
        self.act_tree.tag_configure("error", foreground=_BAD)

    # ------------------------------------------------- background work

    def status(self, text: str):
        self.status_var.set(text)

    def run_async(self, work, done, busy: Optional[str] = None):
        """Run work() off the UI thread, then done(ok, value) on it."""
        if busy:
            self.status(busy)

        def target():
            try:
                outcome = (True, work())
            except BaseException as exc:             # report, never crash
                outcome = (False, exc)
            self._results.put((done, outcome))

        threading.Thread(target=target, daemon=True).start()

    def _poll(self):
        try:
            while True:
                done, (ok, value) = self._results.get_nowait()
                done(ok, value)
        except queue.Empty:
            pass
        if not self._closing:
            self.root.after(100, self._poll)

    # ----------------------------------------------------- devices tab

    def refresh_devices(self):
        self.refresh_btn.state(["disabled"])
        self.run_async(self.b.devices, self._devices_done,
                       "Scanning USB devices...")

    def _devices_done(self, ok, value):
        self.refresh_btn.state(["!disabled"])
        if not ok:
            self.status(f"Could not list devices: {value}")
            return
        self._devices = value
        _clear(self.dev_tree)
        for index, (device, decision) in enumerate(value):
            self.dev_tree.insert(
                "", "end", iid=str(index), tags=(decision.action,),
                values=(decision.action.upper(), device.name or "Unknown",
                        device.vid or "", device.pid or "",
                        device.serial or "(none)", device.device_type))
        self.status(f"{len(value)} USB device(s) connected.")

    def _selected_device(self) -> Optional[USBDevice]:
        selection = self.dev_tree.selection()
        if not selection:
            messagebox.showinfo("Select a device",
                                "Click a device in the list first.")
            return None
        return self._devices[int(selection[0])][0]

    def on_allow(self):
        device = self._selected_device()
        if device is None:
            return
        if not device.is_storage:
            messagebox.showinfo(
                "Not needed", "Only USB storage devices are controlled, so "
                "this device is already allowed.")
            return
        try:
            message = self.b.allow(device)
        except PolicyError as exc:
            messagebox.showwarning("Cannot allow this device", str(exc))
            return
        self._after_policy_change(message)

    def on_block(self):
        device = self._selected_device()
        if device is None:
            return
        if not messagebox.askyesno(
                "Block this device?",
                f"Add a block rule for:\n{device.label()}\n\nStorage devices "
                "matching it will be disabled whenever they are plugged in "
                "(in enforce mode)."):
            return
        try:
            message = self.b.block(device)
        except PolicyError as exc:
            messagebox.showwarning("Cannot add rule", str(exc))
            return
        self._after_policy_change(message)

    def _after_policy_change(self, message: str):
        self.refresh_policy()
        self.refresh_devices()
        extra = ""
        if self.b.snapshot()["blocked_devices"]:
            extra = (" Some devices are still blocked from earlier: use "
                     "'Restore blocked devices', then re-plug them.")
        self.status(message + " A running monitor applies it automatically."
                    + extra)

    # ------------------------------------------------------ policy tab

    def refresh_policy(self):
        try:
            snap = self.b.snapshot()
        except PolicyError as exc:
            messagebox.showerror("Policy file problem", str(exc))
            return
        self.mode_var.set(snap["mode"])
        self.default_var.set(snap["default"])
        for tree, rules in ((self.allow_tree, snap["allow"]),
                            (self.block_tree, snap["block"])):
            _clear(tree)
            for number, rule in enumerate(rules, start=1):
                tree.insert("", "end", iid=str(number), values=(
                    number, rule.get("vid", "*"), rule.get("pid", "*"),
                    rule.get("serial", "*"), rule.get("description", "")))
        self.warn_label.configure(text="\n".join(snap["warnings"]))

    def on_mode(self):
        wanted = self.mode_var.get()
        if wanted == "enforce":
            note = "" if self.b.is_admin() else (
                "\n\nThis window is NOT running as Administrator/root, so "
                "blocking will not work until you restart it that way.")
            if not messagebox.askyesno(
                    "Switch to enforce mode?",
                    "Unlisted USB storage devices will be disabled as soon as "
                    "they are plugged in." + note):
                self.refresh_policy()
                return
        try:
            self.b.set_mode(wanted)
        except PolicyError as exc:
            messagebox.showerror("Could not change mode", str(exc))
        self.refresh_policy()
        self.status(f"Mode set to {wanted}.")

    def on_default(self):
        try:
            self.b.set_default(self.default_var.get())
        except PolicyError as exc:
            messagebox.showerror("Could not change setting", str(exc))
        self.refresh_policy()
        self.refresh_devices()

    def on_remove(self, which: str):
        tree = self.allow_tree if which == "allow" else self.block_tree
        selection = tree.selection()
        if not selection:
            messagebox.showinfo("Select a rule", "Click a rule to remove first.")
            return
        if not messagebox.askyesno("Remove rule?",
                                   f"Remove {which}list rule #{selection[0]}?"):
            return
        try:
            self.b.remove_rule(which, int(selection[0]))
        except PolicyError as exc:
            messagebox.showerror("Could not remove rule", str(exc))
            return
        self._after_policy_change(f"Removed {which}list rule.")

    # ---------------------------------------------------- activity tab

    def _tick(self):
        try:
            for event in self.b.events(after_id=self._last_event_id):
                self._last_event_id = event["id"]
                self.act_tree.insert(
                    "", "end", tags=(event["severity"],), values=(
                        event["timestamp"][:19].replace("T", " "),
                        event["event_type"], event["severity"],
                        str(event["details"].get("message", ""))[:300]))
            rows = self.act_tree.get_children()
            for old in rows[:-500]:
                self.act_tree.delete(old)
            if rows:
                self.act_tree.see(rows[-1])
        except Exception as exc:                      # keep the clock running
            self.status(f"Activity refresh failed: {exc}")

        try:
            self.lockdown_var.set(self.b.lockdown_summary())
        except Exception:
            pass
        running = self.b.monitor_running()
        if running:
            self.monitor_var.set("Monitor: RUNNING")
        elif self.b.monitor_exit_code() not in (None, 0):
            self.monitor_var.set("Monitor: stopped unexpectedly "
                                 "(see logs\\monitor_errors.log)")
        else:
            self.monitor_var.set("Monitor: stopped")
        self.start_btn.state(["disabled" if running else "!disabled"])
        self.stop_btn.state(["!disabled" if running else "disabled"])

        if not self._closing:
            self.root.after(2000, self._tick)

    def on_start(self):
        snap = self.b.snapshot()
        if snap["mode"] == "enforce" and not self.b.is_admin():
            if not messagebox.askyesno(
                    "Not running as Administrator",
                    "Enforce mode is on but this window is not elevated, so "
                    "devices will NOT be blocked. Start anyway?"):
                return
        try:
            self.b.start_monitor()
        except OSError as exc:
            messagebox.showerror("Could not start the monitor", str(exc))
            return
        self.status("Monitor started.")

    def on_stop(self):
        self.run_async(self.b.stop_monitor,
                       lambda ok, v: self.status(
                           "Monitor stopped." if ok else f"Stop failed: {v}"),
                       "Stopping monitor...")

    def on_restore(self):
        def done(ok, value):
            if ok:
                messagebox.showinfo("Restore", f"Restored {value} device(s).")
                self.refresh_policy()
                self.refresh_devices()
            else:
                messagebox.showerror("Restore failed", str(value))
        self.run_async(self.b.restore, done, "Restoring blocked devices...")

    def on_report(self):
        def done(ok, value):
            if not ok:
                messagebox.showerror("Report failed", str(value))
                return
            self.status(f"Report saved: {value}")
            webbrowser.open(Path(value).resolve().as_uri())
        self.run_async(self.b.make_report, done, "Building report...")

    def on_lockdown_on(self):
        minutes = simpledialog.askinteger(
            "Lock all USB storage",
            "Every USB drive, allowlisted ones included, will stop working,\n"
            "including drives that are plugged in now.\n\n"
            "Lift automatically after how many minutes? (0 = never)",
            parent=self.root, minvalue=0, maxvalue=7 * 24 * 60,
            initialvalue=30)
        if minutes is None:
            return
        def done(ok, value):
            if ok:
                self.status(value)
                self.refresh_devices()
            else:
                messagebox.showerror("Lockdown failed", str(value))
        self.run_async(lambda: self.b.lockdown_on(minutes), done,
                       "Locking USB storage...")

    def on_lockdown_off(self):
        def done(ok, value):
            if ok:
                self.status(value)
                self.refresh_devices()
            else:
                messagebox.showerror("Could not lift lockdown", str(value))
        self.run_async(self.b.lockdown_off, done, "Lifting lockdown...")

    def on_verify(self):
        ok, bad = self.b.verify()
        if ok:
            messagebox.showinfo("Audit log", "The audit log is intact.")
        else:
            messagebox.showerror("Audit log", "The audit log was altered at "
                                 f"or before event #{bad}.")

    # ------------------------------------------------------------ exit

    def on_close(self):
        if self.b.monitor_running():
            if not messagebox.askyesno(
                    "Monitor is running",
                    "Closing the window will also stop the monitor, and USB "
                    "devices will no longer be checked. Exit anyway?"):
                return
            self.b.stop_monitor()
        self._closing = True
        self.root.destroy()


def run_gui(policy_path, db_path):
    if tk is None:
        raise SystemExit(
            "tkinter is not available. On Windows, re-run the Python "
            "installer and tick 'tcl/tk and IDLE'. On Debian/Ubuntu: "
            "sudo apt install python3-tk")
    root = tk.Tk()
    App(root, Backend(policy_path, db_path))
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description="USB framework desktop window")
    parser.add_argument("--policy", default=str(paths.POLICY_FILE))
    parser.add_argument("--db", default=str(paths.DATABASE_FILE))
    args = parser.parse_args()
    try:
        run_gui(args.policy, args.db)
    except PolicyError as exc:
        raise SystemExit(f"Policy error: {exc}")


if __name__ == "__main__":
    main()