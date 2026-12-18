"""Safe read/modify/write of the policy file, used by the CLI (and any GUI).

Every change is validated with PolicyEngine before it is written, the file
is replaced atomically, and the previous version is kept as policies.json.bak.
"""

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from core.policy_engine import PolicyEngine, PolicyError

PLACEHOLDER_SERIAL = "REPLACE_WITH_REAL_SERIAL"

DEFAULT_POLICY = {
    "mode": "audit",
    "default_action": "block",
    "controlled_types": ["storage"],
    "allow_vid_pid_only_rules": False,
    "allowlist": [],
    "blocklist": [],
    "file_auditing": {"enabled": True, "hash_files": False, "hash_max_mb": 100},
    "suspicious_activity": {
        "burst_threshold": 50,
        "burst_window_seconds": 60,
        "large_file_mb": 500,
        "volume_threshold_mb": 1024,
        "volume_window_seconds": 300,
        "sensitive_extensions": [".kdbx", ".pst", ".ost", ".sql", ".bak",
                                 ".pem", ".key", ".pfx", ".db"],
    },
    "threat_detection": {"enabled": True, "alert_new_hid": True,
                         "block_on_spoof": True},
}

LISTS = ("allowlist", "blocklist")


def _norm(value: Optional[str]) -> Optional[str]:
    value = (value or "").strip().upper()
    return value or None


class PolicyStore:
    def __init__(self, path):
        self.path = Path(path)

    # ------------------------------------------------------------ I/O

    def load(self) -> dict:
        if not self.path.exists():
            return json.loads(json.dumps(DEFAULT_POLICY))
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"Policy file is not valid JSON: {exc}")

    def save(self, data: dict) -> None:
        PolicyEngine(data)  # raises PolicyError if the result is invalid
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            shutil.copy2(self.path, self.path.with_name(self.path.name + ".bak"))
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
                handle.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise

    # ---------------------------------------------------------- edits

    def add_rule(self, list_name: str, vid: Optional[str] = None,
                 pid: Optional[str] = None, serial: Optional[str] = None,
                 description: str = "") -> bool:
        """Add a rule. Returns False if an identical rule already exists."""
        if list_name not in LISTS:
            raise PolicyError(f"unknown list '{list_name}'")
        vid, pid, serial = _norm(vid), _norm(pid), _norm(serial)
        data = self.load()

        if (list_name == "allowlist" and not serial
                and not data.get("allow_vid_pid_only_rules", False)):
            raise PolicyError(
                "An allow rule needs a serial number: VID/PID alone can be "
                "cloned, so such rules are ignored by default.")

        rules = data.setdefault(list_name, [])
        # drop the shipped example entry the first time a real rule is added
        rules[:] = [r for r in rules
                    if _norm(r.get("serial")) != PLACEHOLDER_SERIAL]

        key = (vid, pid, serial)
        for existing in rules:
            if (_norm(existing.get("vid")), _norm(existing.get("pid")),
                    _norm(existing.get("serial"))) == key:
                return False

        rule = {k: v for k, v in (("vid", vid), ("pid", pid),
                                  ("serial", serial)) if v}
        if description:
            rule["description"] = description
        rules.append(rule)
        self.save(data)
        return True

    def remove_rule(self, list_name: str, number: int) -> dict:
        """Remove rule `number` (1-based, as shown by `policy show`)."""
        if list_name not in LISTS:
            raise PolicyError(f"unknown list '{list_name}'")
        data = self.load()
        rules = data.get(list_name, [])
        if not 1 <= number <= len(rules):
            raise PolicyError(
                f"{list_name} has {len(rules)} rule(s); no rule number {number}")
        removed = rules.pop(number - 1)
        self.save(data)
        return removed

    def set_mode(self, mode: str) -> None:
        data = self.load()
        data["mode"] = mode
        self.save(data)

    def set_default_action(self, action: str) -> None:
        data = self.load()
        data["default_action"] = action
        self.save(data)