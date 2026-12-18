"""Spoofing and BadUSB indicators for newly connected devices.

The policy engine answers "is this device allowed?". This module asks a
different question: "is this device lying about what it is?" It compares
the device with everything the framework has seen before (the audit
database) and with the allowlist.

Checks
  badusb_combo            a storage device that also presents a keyboard /
                          HID interface (classic BadUSB: a "flash drive"
                          that types commands)
  capability_change       a known identity (VID+PID+serial) that used to be
                          plain storage now presents HID, or the reverse
                          (re-flashed firmware)
  serial_identity_mismatch  a unique serial seen before under a different
                          VID/PID (cloned or forged serial)
  allowlist_serial_spoof  serial of an allowlisted device, but VID/PID that
                          differ from the rule (impersonating a trusted
                          device)
  new_hid                 a keyboard/HID device never seen before was
                          plugged in while the monitor was running

Only unique serials are used for identity history: Windows-made serials
and placeholders such as 000000000 are shared by unrelated devices and
would produce false alarms.

Findings are indicators, not proof; they are logged as alerts and, when
`block_on_spoof` is on, turn an "allow" verdict for storage into "block".
"""

from dataclasses import dataclass
from typing import List, Set

from core.device_model import USBDevice

DEFAULTS = {
    "enabled": True,
    "alert_new_hid": True,
    "block_on_spoof": True,
}

# Kinds that justify overriding an allow decision (block_on_spoof).
BLOCKING_KINDS = {"badusb_combo", "capability_change",
                  "serial_identity_mismatch", "allowlist_serial_spoof"}


@dataclass(frozen=True)
class Finding:
    kind: str
    severity: str          # "warning" | "alert"
    message: str

    @property
    def blocking(self) -> bool:
        return self.kind in BLOCKING_KINDS


def settings(config: dict) -> dict:
    merged = dict(DEFAULTS)
    merged.update(config or {})
    return merged


def _capabilities(device_type, hid_classes) -> Set[str]:
    caps = set()
    if device_type == "storage":
        caps.add("storage")
    if device_type == "hid" or hid_classes:
        caps.add("hid")
    return caps


class ThreatDetector:
    def __init__(self, database):
        self.db = database

    def inspect(self, device: USBDevice, policy, startup: bool = False
                ) -> List[Finding]:
        """Call BEFORE the device_connected event for this arrival is
        written, so the history only contains earlier sightings."""
        cfg = settings(getattr(policy, "threat_detection", {}))
        if not cfg["enabled"]:
            return []
        findings: List[Finding] = []
        label = device.label()

        # 1. Storage + keyboard/HID in one device.
        if device.is_storage and device.hid_classes:
            kinds = ", ".join(device.hid_classes)
            findings.append(Finding(
                "badusb_combo", "alert",
                f"Possible BadUSB: storage device {label} also presents "
                f"HID interfaces ({kinds})"))

        unique = device.has_unique_serial
        now_caps = _capabilities(device.device_type, device.hid_classes)

        # 2. Same identity, different capabilities than before.
        if unique and device.vid and device.pid:
            history = self.db.device_sightings(device.vid, device.pid,
                                               device.serial)
            before: Set[str] = set()
            for row in history:
                before |= _capabilities(row["device_type"],
                                        row["details"].get("hid_classes"))
            gained = now_caps - before
            if before and gained:
                findings.append(Finding(
                    "capability_change", "alert",
                    f"Suspicious device: {label} was previously seen as "
                    f"{'+'.join(sorted(before))} but now presents "
                    f"{'+'.join(sorted(now_caps))} (possible re-flashed "
                    "firmware)"))

        # 3. Unique serial seen before with another VID/PID.
        if unique:
            others = {(r["vid"], r["pid"])
                      for r in self.db.device_sightings(serial=device.serial)
                      if r["vid"] and r["pid"]
                      and (r["vid"].upper(), r["pid"].upper())
                      != (device.vid, device.pid)}
            if others:
                seen = ", ".join(f"{v}:{p}" for v, p in sorted(others))
                findings.append(Finding(
                    "serial_identity_mismatch", "alert",
                    f"Suspicious device with spoofed serial detected: "
                    f"{label} uses a serial previously seen on VID:PID "
                    f"{seen}"))

        # 4. Allowlisted serial with the wrong VID/PID.
        if device.serial:
            for rule in getattr(policy, "allowlist", []):
                if (rule.serial and rule.serial == device.serial
                        and ((rule.vid and rule.vid != device.vid)
                             or (rule.pid and rule.pid != device.pid))):
                    findings.append(Finding(
                        "allowlist_serial_spoof", "alert",
                        f"Suspicious device with spoofed serial detected: "
                        f"{label} carries the serial of allowlisted device "
                        f"{rule.describe()} but a different VID/PID"))
                    break

        # 5. Brand-new keyboard/HID plugged in while we were watching.
        if (cfg["alert_new_hid"] and not startup and "hid" in now_caps
                and not device.is_storage):
            if device.vid and device.pid:
                seen_before = self.db.device_sightings(
                    device.vid, device.pid,
                    device.serial if unique else None)
            else:
                seen_before = []
            if not seen_before:
                keyboard = device.has_keyboard
                findings.append(Finding(
                    "new_hid", "alert" if keyboard else "warning",
                    f"New {'keyboard' if keyboard else 'HID'} device "
                    f"connected: {label}. Keystroke-injection devices "
                    "(BadUSB, Rubber Ducky) appear as keyboards; confirm "
                    "this one is expected"))

        return findings