"""Allowlist / blocklist evaluation.

Decision order:
  1. A matching blocklist rule always wins.
  2. Device types outside `controlled_types` are allowed.
  3. A matching allowlist rule allows the device.
  4. Otherwise `default_action` applies.

VID/PID alone is not a trust anchor (identifiers can be cloned), so
allowlist rules must include a serial number unless the policy explicitly
sets allow_vid_pid_only_rules. Devices without a real serial can therefore
never match a serial-based allow rule.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from core.device_model import USBDevice

_HEX4 = re.compile(r"^[0-9A-F]{4}$")


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    vid: Optional[str]
    pid: Optional[str]
    serial: Optional[str]
    description: str = ""

    def matches(self, device: USBDevice) -> bool:
        if self.vid and device.vid != self.vid:
            return False
        if self.pid and device.pid != self.pid:
            return False
        if self.serial:
            if not device.has_trusted_serial:
                return False
            if device.serial != self.serial:
                return False
        return True

    def describe(self) -> str:
        return (
            f"VID:{self.vid or '*'} PID:{self.pid or '*'} "
            f"SN:{self.serial or '*'}"
            + (f" ({self.description})" if self.description else "")
        )


@dataclass(frozen=True)
class Decision:
    action: str            # "allow" | "block"
    list_name: str         # "blocklist" | "allowlist" | "default" | "type"
    reason: str
    rule: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.action == "allow"


def _parse_rule(raw: dict, where: str) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: rule must be an object")
    vid = (raw.get("vid") or "").strip().upper() or None
    pid = (raw.get("pid") or "").strip().upper() or None
    serial = (raw.get("serial") or "").strip().upper() or None
    for label, value in (("vid", vid), ("pid", pid)):
        if value and not _HEX4.match(value):
            raise PolicyError(f"{where}: {label} must be 4 hex digits")
    if not (vid or pid or serial):
        raise PolicyError(f"{where}: rule has no vid, pid or serial")
    return Rule(vid, pid, serial, str(raw.get("description", "")))


class PolicyEngine:
    def __init__(self, config: dict):
        self.warnings: List[str] = []

        self.mode = config.get("mode", "audit")
        if self.mode not in ("audit", "enforce"):
            raise PolicyError("mode must be 'audit' or 'enforce'")

        self.default_action = config.get("default_action", "block")
        if self.default_action not in ("allow", "block"):
            raise PolicyError("default_action must be 'allow' or 'block'")

        self.controlled_types = set(config.get("controlled_types", ["storage"]))
        self.allow_vid_pid_only = bool(config.get("allow_vid_pid_only_rules", False))

        self.blocklist = [
            _parse_rule(r, f"blocklist[{i}]")
            for i, r in enumerate(config.get("blocklist", []))
        ]

        self.allowlist: List[Rule] = []
        for i, raw in enumerate(config.get("allowlist", [])):
            rule = _parse_rule(raw, f"allowlist[{i}]")
            if not rule.serial and not self.allow_vid_pid_only:
                self.warnings.append(
                    f"allowlist[{i}] ignored: no serial number and "
                    "allow_vid_pid_only_rules is false"
                )
                continue
            self.allowlist.append(rule)

        self.file_auditing = config.get("file_auditing", {})
        self.suspicious = config.get("suspicious_activity", {})
        self.threat_detection = config.get("threat_detection", {})
        for key, value in self.threat_detection.items():
            if not isinstance(value, bool):
                raise PolicyError(f"threat_detection.{key} must be true or false")
        for key in ("burst_threshold", "burst_window_seconds", "large_file_mb",
                    "volume_threshold_mb", "volume_window_seconds"):
            value = self.suspicious.get(key)
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, (int, float))
                                      or value <= 0):
                raise PolicyError(
                    f"suspicious_activity.{key} must be a positive number")

    @classmethod
    def from_file(cls, path) -> "PolicyEngine":
        path = Path(path)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return cls(json.load(handle))
        except FileNotFoundError:
            raise PolicyError(f"Policy file not found: {path}")
        except json.JSONDecodeError as exc:
            raise PolicyError(f"Policy file is not valid JSON: {exc}")

    def evaluate(self, device: USBDevice) -> Decision:
        for rule in self.blocklist:
            if rule.matches(device):
                return Decision("block", "blocklist",
                                "Matched blocklist rule", rule.describe())

        if device.device_type not in self.controlled_types:
            return Decision("allow", "type",
                            f"Device type '{device.device_type}' is not controlled")

        for rule in self.allowlist:
            if rule.matches(device):
                return Decision("allow", "allowlist",
                                "Matched allowlist rule", rule.describe())

        reason = "No allowlist rule matched"
        if device.serial_is_synthetic or not device.serial:
            reason += " (device has no trustworthy serial number)"
        return Decision(self.default_action, "default", reason)