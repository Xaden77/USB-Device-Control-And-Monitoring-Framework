"""Windows enforcement: disable / re-enable PnP devices.

Only storage child devices are ever disabled by the controller (see
core/controller.py); keyboards, mice and hubs are never touched, per the
README warning about disrupting essential peripherals.
"""

import ctypes
from typing import Tuple

from platforms.windows import pnp


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def disable(instance_id: str) -> Tuple[bool, str]:
    if not is_admin():
        return False, "Administrator privileges are required"
    return pnp.set_device_enabled(instance_id, False)


def enable(instance_id: str) -> Tuple[bool, str]:
    if not is_admin():
        return False, "Administrator privileges are required"
    return pnp.set_device_enabled(instance_id, True)


# ------------------------------------------------------------------
# Machine-wide USB storage lockdown
# ------------------------------------------------------------------
# USBSTOR (classic mass storage) and UASPStor (USB Attached SCSI) are the
# two Windows drivers for USB drives. Setting a service's Start value to 4
# (disabled) stops Windows from loading it for drives plugged in from now
# on; drives already in use are handled by disabling their disk devices
# (see core/lockdown.py). Start=3 (load on demand) is the Windows default.

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
STORAGE_SERVICES = ("USBSTOR", "UASPStor")
START_DISABLED = 4
START_DEFAULT = 3


def _winreg():
    import winreg
    return winreg


def read_service_starts(reg=None) -> dict:
    """{service: Start value} for the storage services that exist."""
    reg = reg or _winreg()
    values = {}
    for name in STORAGE_SERVICES:
        try:
            with reg.OpenKey(reg.HKEY_LOCAL_MACHINE,
                             f"{_SERVICES_KEY}\\{name}") as key:
                values[name] = int(reg.QueryValueEx(key, "Start")[0])
        except FileNotFoundError:
            continue  # service not installed on this Windows version
    return values


def write_service_starts(values: dict, reg=None) -> None:
    reg = reg or _winreg()
    for name, start in values.items():
        with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, f"{_SERVICES_KEY}\\{name}",
                         0, reg.KEY_SET_VALUE) as key:
            reg.SetValueEx(key, "Start", 0, reg.REG_DWORD, int(start))


def lock_storage_drivers(reg=None, admin_check=None):
    """Returns (ok, message, token); the token holds the original values."""
    if not (admin_check or is_admin)():
        return False, "Administrator privileges are required", {}
    try:
        original = read_service_starts(reg)
        if not original:
            return False, "No USB storage driver services were found", {}
        write_service_starts({n: START_DISABLED for n in original}, reg)
    except OSError as exc:
        return False, f"Could not change the driver settings: {exc}", {}
    return True, ("USB storage drivers disabled: "
                  + ", ".join(sorted(original))), {"service_start": original}


def unlock_storage_drivers(token: dict, reg=None, admin_check=None):
    """Put back exactly what lock_storage_drivers() found. A service that
    was already disabled before (e.g. by Group Policy) stays disabled."""
    if not (admin_check or is_admin)():
        return False, "Administrator privileges are required"
    original = (token or {}).get("service_start") or {}
    try:
        present = read_service_starts(reg)
        restore = {name: int(original.get(name, START_DEFAULT))
                   for name in present}
        write_service_starts(restore, reg)
    except OSError as exc:
        return False, f"Could not restore the driver settings: {exc}"
    return True, "USB storage drivers restored: " + ", ".join(
        f"{n}={v}" for n, v in sorted(restore.items()))


def storage_drivers_locked(reg=None):
    try:
        values = read_service_starts(reg)
    except OSError:
        return None
    if not values:
        return None
    return all(v == START_DISABLED for v in values.values())