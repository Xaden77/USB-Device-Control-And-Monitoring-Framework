"""Start the monitor automatically at logon (Windows Task Scheduler).

The task runs with the highest privileges of the user who creates it, so
blocking works without a UAC prompt, and it uses pythonw.exe (or the
packaged .exe) so no console window appears. Creating or removing the task
needs an Administrator terminal.
"""

import ctypes
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

TASK_NAME = "USBFrameworkMonitor"
PROJECT_DIR = Path(__file__).resolve().parent.parent


WINDOWED_EXE = "usbfw-gui.exe"   # built from launcher_gui.py, no console


def monitor_command() -> List[str]:
    """The command line the scheduled task will run."""
    if getattr(sys, "frozen", False):                 # packaged .exe
        # Prefer the windowed build next to us, so no console window
        # appears at every logon; fall back to whichever exe this is.
        exe = Path(sys.executable)
        windowed = exe.with_name(WINDOWED_EXE)
        return [str(windowed if windowed.exists() else exe), "run"]
    exe = Path(sys.executable)
    windowless = exe.with_name("pythonw.exe")
    if windowless.exists():
        exe = windowless
    return [str(exe), str(PROJECT_DIR / "main.py"), "run"]


def task_action(command: Optional[List[str]] = None) -> str:
    """Quote every part: install folders often contain spaces."""
    return " ".join(f'"{part}"' for part in (command or monitor_command()))


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, text=True)


def _unsupported() -> Tuple[bool, str]:
    return False, ("Autostart is only implemented for Windows (Task "
                   "Scheduler). On Linux, run the monitor from a systemd unit.")


def enable() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return _unsupported()
    if not _is_admin():
        return False, "Run this from an Administrator terminal."
    result = _schtasks("/Create", "/TN", TASK_NAME, "/TR", task_action(),
                       "/SC", "ONLOGON", "/RL", "HIGHEST", "/F")
    if result.returncode == 0:
        return True, ("Autostart enabled: the monitor will start at your next "
                      "logon. To start it now: schtasks /Run /TN " + TASK_NAME)
    return False, (result.stderr or result.stdout).strip()


def disable() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return _unsupported()
    if not _is_admin():
        return False, "Run this from an Administrator terminal."
    result = _schtasks("/Delete", "/TN", TASK_NAME, "/F")
    if result.returncode == 0:
        return True, "Autostart disabled."
    return False, (result.stderr or result.stdout).strip()


def status() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return _unsupported()
    result = _schtasks("/Query", "/TN", TASK_NAME)
    if result.returncode == 0:
        return True, "Autostart is ON (scheduled task " + TASK_NAME + ")."
    return False, "Autostart is OFF."