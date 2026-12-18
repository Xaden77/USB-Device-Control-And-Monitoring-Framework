"""Temporary machine-wide USB storage lockdown.

`lockdown on` does two things:
  1. tells the OS not to load USB storage drivers, so no drive plugged in
     afterwards can be used (allowlisted ones included);
  2. disables the disk devices of drives that are already connected.

`lockdown off` (or the expiry time passing) undoes exactly that: the
driver settings go back to what they were before, and only the disks the
lockdown disabled are re-enabled (devices blocked by policy stay blocked).

The lockdown applies in both audit and enforce mode: it is an explicit
administrator action, not a policy verdict.

State lives in the audit database's settings table, so the CLI, the GUI
and a running monitor all see the same lockdown. Expiry is checked by the
running monitor (about every 30 seconds) and whenever `lockdown status` is
run; if neither runs, the lockdown stays on until one does.
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

_ACTIVE = "lockdown_active"
_UNTIL = "lockdown_until"
_TOKEN = "lockdown_token"
_SINCE = "lockdown_since"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


class StorageLockdown:
    def __init__(self, adapter, database, logger, clock=_now):
        self.adapter = adapter
        self.db = database
        self.log = logger
        self._clock = clock

    # --------------------------------------------------------- state

    def is_active(self) -> bool:
        return self.db.get_setting(_ACTIVE) == "1"

    def until(self) -> Optional[datetime]:
        value = self.db.get_setting(_UNTIL)
        return datetime.fromisoformat(value) if value else None

    def status(self) -> dict:
        return {
            "active": self.is_active(),
            "since": self.db.get_setting(_SINCE),
            "until": self.db.get_setting(_UNTIL) or None,
            "drivers_locked": self.adapter.storage_locked(),
            "disabled_disks": len(self.db.list_blocked(reason="lockdown")),
        }

    # -------------------------------------------------------- actions

    def enable(self, minutes: Optional[int] = None,
               include_connected: bool = True) -> Tuple[bool, str]:
        if minutes is not None and minutes <= 0:
            return False, "Minutes must be a positive number"
        until = (_iso(self._clock() + timedelta(minutes=minutes))
                 if minutes else "")

        if self.is_active():                     # just change the expiry
            self.db.set_setting(_UNTIL, until)
            text = (f"Lockdown already active; now lasts until {until} UTC"
                    if until else "Lockdown already active; now has no end time")
            self.log.record("storage_lockdown", text, severity="alert",
                            action="extend", until=until or None)
            return True, text

        if not self.adapter.is_privileged():
            return False, "Administrator privileges are required"
        ok, message, token = self.adapter.lock_storage()
        if not ok:
            self.log.record("enforcement_error",
                            f"Storage lockdown failed: {message}",
                            severity="error")
            return False, message

        self.db.set_setting(_TOKEN, json.dumps(token))
        self.db.set_setting(_UNTIL, until)
        self.db.set_setting(_SINCE, _iso(self._clock()))
        self.db.set_setting(_ACTIVE, "1")

        disabled, failed = (self._disable_connected() if include_connected
                            else (0, 0))
        text = ("USB STORAGE LOCKDOWN ON"
                + (f" until {until} UTC" if until else " (no end time)")
                + f" | {message}"
                + (f" | {disabled} connected disk(s) disabled" if disabled else "")
                + (f" | {failed} could not be disabled" if failed else ""))
        self.log.record("storage_lockdown", text, severity="alert",
                        action="on", until=until or None,
                        disabled_disks=disabled, failed_disks=failed)
        return True, text

    def disable(self, why: str = "manual") -> Tuple[bool, str]:
        if not self.is_active():
            return True, "Lockdown is not active"
        if not self.adapter.is_privileged():
            return False, "Administrator privileges are required"
        token = json.loads(self.db.get_setting(_TOKEN) or "{}")
        ok, message = self.adapter.unlock_storage(token)
        if not ok:
            self.log.record("enforcement_error",
                            f"Could not lift storage lockdown: {message}",
                            severity="error")
            return False, message

        restored = 0
        for row in self.db.list_blocked(reason="lockdown"):
            done, _ = self.adapter.unblock(row["instance_id"])
            if done:
                self.db.remove_blocked(row["instance_id"])
                restored += 1
        for key in (_ACTIVE, _UNTIL, _TOKEN, _SINCE):
            self.db.set_setting(key, None)

        text = (f"USB storage lockdown OFF ({why}) | {message}"
                + (f" | {restored} disk(s) re-enabled" if restored else "")
                + ". Re-plug drives to use them again.")
        self.log.record("storage_lockdown", text, action="off", reason=why,
                        restored_disks=restored)
        return True, text

    def check_expiry(self) -> bool:
        """Lift an expired lockdown. Returns True if it was lifted."""
        if not self.is_active():
            return False
        until = self.until()
        if until is None or self._clock() < until:
            return False
        return self.disable("expired")[0]

    # ------------------------------------------------------- helpers

    def _disable_connected(self) -> Tuple[int, int]:
        disabled = failed = 0
        already = {r["instance_id"] for r in self.db.list_blocked()}
        for device in self.adapter.list_present_devices():
            device = self.adapter.identify(device)
            if not device.is_storage:
                continue
            for instance_id in device.storage_instance_ids:
                if instance_id in already:
                    continue
                ok, _ = self.adapter.block(instance_id)
                if ok:
                    self.db.add_blocked(instance_id, device.to_dict(),
                                        reason="lockdown")
                    disabled += 1
                else:
                    failed += 1
        return disabled, failed