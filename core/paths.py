"""Central definition of every path the framework reads or writes.

All locations are resolved relative to the project root (the folder that
contains main.py), NOT the current working directory, so the framework
behaves the same no matter where it is launched from. When the program is
packaged into an .exe, the root is the folder that contains the .exe.

Set the USB_FRAMEWORK_HOME environment variable to relocate everything.
"""

import os
import sys
from pathlib import Path


def _default_root() -> Path:
    if getattr(sys, "frozen", False):            # built with PyInstaller
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


PROJECT_ROOT = Path(os.environ.get("USB_FRAMEWORK_HOME") or _default_root())

STORAGE_DIR = PROJECT_ROOT / "storage"
POLICY_FILE = STORAGE_DIR / "policies.json"
DATABASE_FILE = STORAGE_DIR / "usb_framework.db"

LOG_DIR = PROJECT_ROOT / "logs"
LOG_FILE = LOG_DIR / "usb_activity.log"

REPORT_DIR = PROJECT_ROOT / "reports"