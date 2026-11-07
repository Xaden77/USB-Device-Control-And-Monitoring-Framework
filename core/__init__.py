"""Ties detection, policy, enforcement, auditing and logging together.

Events arrive on the platform's message-loop thread and are only queued
there; a worker thread does the slow work (PnP lookups, enforcement).
"""

import queue
import threading
import time
from typing import Optional

from core.device_model import USBDevice, from_interface_path
from core.event_logger import EventLogger
from core.policy_engine import PolicyEngine
from platforms.base import PlatformAdapter
from storage.database import Database


class Controller:
    def __init__(self, policy: PolicyEngine, adapter: PlatformAdapter,
                 logger: EventLogger, database: Database,
                 file_monitor=None):
        self.policy = policy
        self.adapter = adapter
        self.log = logger
        self.db = database
        self.files = file_monitor
        self._queue: "queue.Queue" = queue.Queue()
        self._worker = threading.Thread(target=self._work, daemon=True)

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
            self._worker.join(timeout=10)
            if self.files:
                self.files.stop()
            self.log.record("monitor_stopped", "USB monitor stopped")

    def _work(self):
        while True:
            kind, payload = self._queue.get()
            if kind == "stop":
                return
            try:
                if kind == "arrival":
                    self.handle_arrival(from_interface_path(payload))
                elif kind == "removal":
                    self.handle_removal(from_interface_path(payload))
                elif kind == "scan":
                    self.initial_scan()
            except Exception as exc:  # keep the monitor alive
                self.log.record("monitor_error", f"{kind} handling failed: {exc!r}",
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
        if not identified:
            device = self.adapter.identify(device)

        origin = "present at startup" if startup else "connected"
        self.log.record("device_connected",
                        f"{device.label()} {origin} | type={device.device_type}",
                        device=device, startup=startup)

        decision = self.policy.evaluate(device)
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

        if device.is_storage:
            self._sync_volumes()

    def handle_removal(self, device: USBDevice):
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
        """Re-enable every device this framework disabled (recovery)."""
        restored = 0
        for row in self.db.list_blocked():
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

    def _sync_volumes(self):
        if not self.files:
            return
        roots = set(self.adapter.list_usb_volumes())
        if not roots:  # volumes can lag the device arrival; retry briefly
            for _ in range(3):
                time.sleep(2)
                roots = set(self.adapter.list_usb_volumes())
                if roots:
                    break
        self.files.sync(roots)
