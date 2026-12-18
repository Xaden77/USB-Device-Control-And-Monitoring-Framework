"""Ties detection, policy, enforcement, auditing and logging together.

Events arrive on the platform's message-loop thread and are only queued
there; a worker thread does the slow work (PnP lookups, enforcement).
"""

import os
import queue
import threading
import time
from typing import Dict, Optional

from core.device_model import USBDevice, from_interface_path
from core.event_logger import EventLogger
from core.lockdown import StorageLockdown
from core.policy_engine import Decision, PolicyEngine, PolicyError
from core.threat_detector import ThreatDetector, settings as threat_settings
from platforms.base import PlatformAdapter
from storage.database import Database


class Controller:
    TICK_SECONDS = 30       # how often timed jobs (lockdown expiry) run
    def __init__(self, policy: PolicyEngine, adapter: PlatformAdapter,
                 logger: EventLogger, database: Database,
                 file_monitor=None, policy_path: Optional[str] = None,
                 mode_override: Optional[str] = None):
        self.policy = policy
        self._policy_path = policy_path
        self._mode_override = mode_override   # e.g. `run --mode enforce`
        self._policy_mtime = self._policy_stamp()
        self.adapter = adapter
        self.log = logger
        self.db = database
        self.files = file_monitor
        self._queue: "queue.Queue" = queue.Queue()
        self._known: Dict[str, USBDevice] = {}  # identified devices by ID
        self._worker = threading.Thread(target=self._work, daemon=True)
        self.threats = ThreatDetector(database)
        self.lockdown = StorageLockdown(adapter, database, logger)

    # ------------------------------------------------------- lifecycle

    def run(self):
        self.log.record("monitor_started",
                        f"USB monitor started in {self.policy.mode.upper()} mode",
                        mode=self.policy.mode)
        for warning in self.policy.warnings:
            self.log.record("policy_warning", warning, severity="warning")
        if self.policy.mode == "enforce" and not self.adapter.is_privileged():
            self.log.record(
                "enforcement_error",
                "Enforce mode requested but the process is not elevated; "
                "devices cannot be blocked. Run as Administrator.",
                severity="error")

        self._worker.start()
        self._queue.put(("scan", None))
        try:
            self.adapter.run_monitor(
                lambda kind, path: self._queue.put((kind, path)))
        except KeyboardInterrupt:
            pass
        finally:
            self._queue.put(("stop", None))
            try:
                self._worker.join(timeout=10)
                if self.files:
                    self.files.stop()
            except KeyboardInterrupt:
                pass  # second Ctrl+C: stop waiting and exit now
            self.log.record("monitor_stopped", "USB monitor stopped")

    def _work(self):
        while True:
            try:
                kind, payload = self._queue.get(timeout=self.TICK_SECONDS)
            except queue.Empty:
                kind, payload = "tick", None
            if kind == "stop":
                return
            try:
                if kind == "arrival":
                    self.handle_arrival(from_interface_path(payload))
                elif kind == "removal":
                    self.handle_removal(from_interface_path(payload))
                elif kind == "volume":
                    self._sync_volumes()   # a drive letter came or went
                elif kind == "scan":
                    self.lockdown.check_expiry()
                    self.initial_scan()
                elif kind == "tick":
                    self.lockdown.check_expiry()
            except Exception as exc:  # keep the monitor alive
                self.log.record("monitor_error", f"{kind} handling failed: {exc!r}",
                                severity="error")

    # ------------------------------------------------- policy reload

    def _policy_stamp(self):
        try:
            return os.stat(self._policy_path).st_mtime_ns if self._policy_path else None
        except OSError:
            return None

    def _reload_policy_if_changed(self):
        """Pick up edits made with `allow`/`policy ...` while running."""
        stamp = self._policy_stamp()
        if stamp is None or stamp == self._policy_mtime:
            return
        self._policy_mtime = stamp
        try:
            new = PolicyEngine.from_file(self._policy_path)
        except PolicyError as exc:
            self.log.record("policy_warning",
                            f"Policy reload failed, keeping previous policy: {exc}",
                            severity="warning")
            return
        if self._mode_override:
            new.mode = self._mode_override
        self.policy = new
        self.log.record("policy_reloaded",
                        f"Policy reloaded | mode={new.mode} "
                        f"allow={len(new.allowlist)} block={len(new.blocklist)}",
                        mode=new.mode)
        for warning in new.warnings:
            self.log.record("policy_warning", warning, severity="warning")
        if new.mode == "enforce" and not self.adapter.is_privileged():
            self.log.record("enforcement_error",
                            "Enforce mode is active but the process is not "
                            "elevated; devices cannot be blocked.",
                            severity="error")

    # --------------------------------------------------------- handlers

    def initial_scan(self):
        """Evaluate devices that were already plugged in at startup."""
        for device in self.adapter.list_present_devices():
            self.handle_arrival(self.adapter.identify(device),
                                identified=True, startup=True)
        self._sync_volumes()

    def handle_arrival(self, device: USBDevice, identified: bool = False,
                       startup: bool = False):
        self._reload_policy_if_changed()
        if not identified:
            device = self.adapter.identify(device)

        # Before device_connected is written: history = earlier sightings.
        findings = self.threats.inspect(device, self.policy, startup)

        origin = "present at startup" if startup else "connected"
        hid = (f" | hid={','.join(device.hid_classes)}"
               if device.hid_classes else "")
        self.log.record("device_connected",
                        f"{device.label()} {origin} | type={device.device_type}"
                        + hid, device=device, startup=startup,
                        hid_classes=list(device.hid_classes))

        for finding in findings:
            self.log.record("suspicious_device", finding.message,
                            severity=finding.severity, device=device,
                            reason=finding.kind)

        if device.is_storage and self.lockdown.is_active():
            self.log.record("lockdown_blocked",
                            f"{device.label()} connected during USB storage "
                            "lockdown; storage drivers are disabled",
                            severity="warning", device=device)

        decision = self.policy.evaluate(device)
        blocking = [f.kind for f in findings if f.blocking]
        if (decision.allowed and blocking
                and threat_settings(self.policy.threat_detection)["block_on_spoof"]):
            decision = Decision("block", "threat",
                                "Overridden by spoofing/BadUSB indicators: "
                                + ", ".join(blocking))
        self.log.record(
            "authorization_decision",
            f"{decision.action.upper()} | {decision.reason}"
            + (f" | rule {decision.rule}" if decision.rule else ""),
            device=device, action=decision.action, list=decision.list_name,
            rule=decision.rule, mode=self.policy.mode)

        if not decision.allowed:
            self.log.record(
                "unauthorized_attempt",
                f"Unauthorized device: {device.label()} | {decision.reason}",
                severity="warning", device=device, startup=startup)
            self._enforce(device)

        if device.instance_id:
            self._known[device.instance_id.upper()] = device
        if device.is_storage:
            self._sync_volumes(wait=True)

    def handle_removal(self, device: USBDevice):
        # The removal notice only carries IDs; reuse what we learned earlier
        # so the log shows the real name and type.
        key = (device.instance_id or "").upper()
        device = self._known.pop(key, device)
        self.log.record("device_disconnected", f"{device.label()} removed",
                        device=device)
        self._sync_volumes()

    # ------------------------------------------------------ enforcement

    def _enforce(self, device: USBDevice):
        if self.policy.mode != "enforce":
            self.log.record("enforcement_action",
                            f"AUDIT MODE: would block {device.label()}",
                            device=device, performed=False)
            return

        if not device.is_storage or not device.storage_instance_ids:
            self.log.record(
                "enforcement_skipped",
                f"Not blocking {device.label()}: only USB storage devices "
                "are blocked (never keyboards, mice or hubs)",
                severity="warning", device=device)
            return

        for instance_id in device.storage_instance_ids:
            ok, message = self.adapter.block(instance_id)
            if ok:
                self.db.add_blocked(instance_id, device.to_dict())
                self.log.record("enforcement_action",
                                f"BLOCKED storage device {instance_id}",
                                severity="alert", device=device,
                                performed=True, target=instance_id)
            else:
                self.log.record("enforcement_error",
                                f"Failed to block {instance_id}: {message}",
                                severity="error", device=device,
                                target=instance_id)

    def restore_blocked(self) -> int:
        """Re-enable every device this framework disabled (recovery).
        Disks disabled by an active storage lockdown are left alone."""
        restored = 0
        locked = self.lockdown.is_active()
        for row in self.db.list_blocked():
            if locked and row.get("reason") == "lockdown":
                continue  # lifted by `lockdown off`, not by restore
            ok, message = self.adapter.unblock(row["instance_id"])
            if ok:
                self.db.remove_blocked(row["instance_id"])
                self.log.record("enforcement_action",
                                f"RESTORED {row['instance_id']}",
                                performed=True, target=row["instance_id"])
                restored += 1
            else:
                self.log.record("enforcement_error",
                                f"Could not restore {row['instance_id']}: {message}",
                                severity="error")
        return restored

    # ------------------------------------------------- file auditing

    def _sync_volumes(self, wait: bool = False):
        """Point the file watcher at the current USB volumes.

        wait=True (a storage device just arrived): its drive letter can lag
        behind the arrival, so retry for a few seconds. Otherwise one look.
        """
        if not self.files:
            return
        roots = set(self.adapter.list_usb_volumes())
        if wait and not roots:
            for _ in range(3):
                time.sleep(2)
                roots = set(self.adapter.list_usb_volumes())
                if roots:
                    break
        self.files.sync(roots)