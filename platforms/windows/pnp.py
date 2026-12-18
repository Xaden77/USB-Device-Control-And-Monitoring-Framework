"""PowerShell-backed Plug and Play queries (Windows only).

Values that originate from devices (instance IDs) are passed to PowerShell
through environment variables, never interpolated into script text, so a
hostile device name/ID cannot inject commands.
"""

import base64
import json
import logging
import os
import subprocess
from typing import List, Optional

_PS = ["powershell", "-NoProfile", "-NonInteractive",
       "-ExecutionPolicy", "Bypass", "-EncodedCommand"]

_PRESENT_SCRIPT = r"""
Get-PnpDevice -PresentOnly |
Where-Object { $_.InstanceId -like 'USB\VID_*' } |
Select-Object FriendlyName, InstanceId, Class, Status |
ConvertTo-Json -Depth 3
"""

# Walks DEVPKEY_Device_Children so storage is found regardless of whether
# the device exposes a real serial number (USBSTOR\, SCSI\ for UASP, ...).
# Every child is recorded, but only USB\ nodes (composite interfaces, hubs)
# and HID\ nodes (so a Keyboard child under HIDClass is seen) are walked
# further. Drives are leaves, and descending into e.g. Bluetooth
# radios (dozens of nested virtual devices) made the lookup time out.
_DESCENDANTS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$all = @{}
foreach ($d in Get-PnpDevice -PresentOnly) { $all[$d.InstanceId] = $d }
function Walk($id, $depth) {
    if ($depth -gt 3) { return }
    $kids = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Children').Data
    foreach ($k in $kids) {
        $d = $all[$k]
        [pscustomobject]@{
            InstanceId = $k
            FriendlyName = $d.FriendlyName
            Class = $d.Class
            Status = $d.Status
        }
        if ($k -like 'USB\*' -or $k -like 'HID\*') { Walk $k ($depth + 1) }
    }
}
$p = $all[$env:USB_FW_INSTANCE_ID]
$parent = [pscustomobject]@{
    FriendlyName = $p.FriendlyName
    Class = $p.Class
    Status = $p.Status
}
[pscustomobject]@{
    Parent = $parent
    Children = @(Walk $env:USB_FW_INSTANCE_ID 0)
} | ConvertTo-Json -Depth 4
"""

_VOLUMES_SCRIPT = r"""
Get-Disk | Where-Object { $_.BusType -eq 'USB' } | Get-Partition |
Where-Object { $_.DriveLetter } |
ForEach-Object { ([string]$_.DriveLetter) + ':\' } | ConvertTo-Json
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
    # -EncodedCommand (base64 UTF-16LE) avoids every command-line quoting
    # problem with multi-line scripts.
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        return subprocess.run(
            _PS + [encoded], capture_output=True, text=True,
            timeout=timeout, env=env,
        )
    except subprocess.TimeoutExpired:
        # Re-raise without the (huge) encoded command in the message.
        raise subprocess.SubprocessError(
            f"PowerShell did not finish within {timeout} seconds") from None


def _short_error(stderr: str) -> str:
    """PowerShell wraps errors in CLIXML; pull out just the message text."""
    import re
    text = (stderr or "").strip()
    if not text:
        return "<empty>"
    parts = re.findall(r'<S S="Error">(.*?)</S>', text, flags=re.S)
    if parts:
        text = " ".join(p.replace("_x000D__x000A_", " ") for p in parts)
    return re.sub(r"\s+", " ", text)[:400]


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
    """Return {"parent", "children", "failed"} for a USB device."""
    try:
        result = run_powershell(
            _DESCENDANTS_SCRIPT, {"USB_FW_INSTANCE_ID": instance_id},
            timeout=30)
    except (subprocess.SubprocessError, OSError) as exc:
        logging.warning("PnP child lookup failed for %s: %s", instance_id, exc)
        return {"parent": None, "children": [], "failed": True}
    data = _json_or_none(result.stdout)
    if data is None:
        logging.warning(
            "PnP child lookup for %s returned nothing usable "
            "(exit code %s). stderr: %s", instance_id, result.returncode,
            _short_error(result.stderr))
        return {"parent": None, "children": [], "failed": True}
    return {
        "parent": data.get("Parent"),
        "children": _as_list(data.get("Children")),
        "failed": False,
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