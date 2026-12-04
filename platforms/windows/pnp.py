"""PowerShell-backed Plug and Play queries (Windows only).

Values that originate from devices (instance IDs) are passed to PowerShell
through environment variables, never interpolated into script text, so a
hostile device name/ID cannot inject commands.
"""

import json
import logging
import os
import subprocess
from typing import List, Optional

_PS = ["powershell", "-NoProfile", "-NonInteractive",
       "-ExecutionPolicy", "Bypass", "-Command"]

_PRESENT_SCRIPT = r"""
Get-PnpDevice -PresentOnly |
Where-Object { $_.InstanceId -like 'USB\VID_*' } |
Select-Object FriendlyName, InstanceId, Class, Status |
ConvertTo-Json -Depth 3
"""

# Walks DEVPKEY_Device_Children so storage is found regardless of whether
# the device exposes a real serial number (USBSTOR\, SCSI\ for UASP, ...).
_DESCENDANTS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
function Walk($id, $depth) {
    if ($depth -gt 4) { return }
    $kids = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Children').Data
    foreach ($k in $kids) {
        $d = Get-PnpDevice -InstanceId $k
        if ($d) {
            [pscustomobject]@{
                FriendlyName = $d.FriendlyName; InstanceId = $d.InstanceId
                Class = $d.Class; Status = $d.Status
            }
        }
        Walk $k ($depth + 1)
    }
}
$p = Get-PnpDevice -InstanceId $env:USB_FW_INSTANCE_ID
[pscustomobject]@{
    Parent = if ($p) { [pscustomobject]@{
        FriendlyName = $p.FriendlyName; Class = $p.Class; Status = $p.Status } }
    Children = @(Walk $env:USB_FW_INSTANCE_ID 0)
} | ConvertTo-Json -Depth 4
"""

_VOLUMES_SCRIPT = r"""
Get-Disk | Where-Object { $_.BusType -eq 'USB' } | Get-Partition |
Where-Object { $_.DriveLetter } |
ForEach-Object { "$($_.DriveLetter):\" } | ConvertTo-Json
"""

_ACTION_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
if ($env:USB_FW_ACTION -eq 'disable') {
    Disable-PnpDevice -InstanceId $env:USB_FW_INSTANCE_ID -Confirm:$false
} else {
    Enable-PnpDevice -InstanceId $env:USB_FW_INSTANCE_ID -Confirm:$false
}
"""


def run_powershell(script: str, extra_env: Optional[dict] = None,
                   timeout: int = 20) -> subprocess.CompletedProcess:
    env = {**os.environ, **(extra_env or {})}
    return subprocess.run(
        _PS + [script], capture_output=True, text=True,
        timeout=timeout, env=env,
    )


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _json_or_none(text: str):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def get_present_usb_entries() -> List[dict]:
    try:
        result = run_powershell(_PRESENT_SCRIPT, timeout=15)
    except (subprocess.SubprocessError, OSError) as exc:
        logging.warning("Could not query PnP devices: %s", exc)
        return []
    return _as_list(_json_or_none(result.stdout))


def get_descendants(instance_id: str) -> dict:
    """Return {"parent": {...}|None, "children": [...]} for a USB device."""
    try:
        result = run_powershell(
            _DESCENDANTS_SCRIPT, {"USB_FW_INSTANCE_ID": instance_id})
    except (subprocess.SubprocessError, OSError) as exc:
        logging.warning("PnP child lookup failed for %s: %s", instance_id, exc)
        return {"parent": None, "children": []}
    data = _json_or_none(result.stdout) or {}
    return {
        "parent": data.get("Parent"),
        "children": _as_list(data.get("Children")),
    }


def get_usb_volumes() -> List[str]:
    try:
        result = run_powershell(_VOLUMES_SCRIPT, timeout=15)
    except (subprocess.SubprocessError, OSError) as exc:
        logging.warning("Could not list USB volumes: %s", exc)
        return []
    return [v for v in _as_list(_json_or_none(result.stdout))
            if isinstance(v, str)]


def set_device_enabled(instance_id: str, enabled: bool):
    """Returns (success, message). Requires an elevated process."""
    try:
        result = run_powershell(
            _ACTION_SCRIPT,
            {"USB_FW_INSTANCE_ID": instance_id,
             "USB_FW_ACTION": "enable" if enabled else "disable"},
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return False, str(exc)
    if result.returncode == 0:
        return True, "ok"
    return False, (result.stderr or result.stdout or "unknown error").strip()
