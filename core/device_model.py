"""Platform-neutral representation of a USB device.

Windows (and later Linux) adapters turn OS-specific data into USBDevice so
the policy engine and reports never deal with OS details.
"""

import re
from dataclasses import dataclass, field, asdict, replace
from typing import Optional, Tuple

_VID_RE = re.compile(r"VID_([0-9A-F]{4})", re.IGNORECASE)
_PID_RE = re.compile(r"PID_([0-9A-F]{4})", re.IGNORECASE)

DEVICE_TYPES = ("storage", "hid", "hub", "other")

_STORAGE_CLASSES = {"diskdrive", "cdrom", "wpd"}
_HID_CLASSES = {"hidclass", "keyboard", "mouse"}
HID_CLASSES = frozenset(_HID_CLASSES)


def extract_vid_pid(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Return upper-case (VID, PID) found in a device path/instance ID."""
    vid = _VID_RE.search(text or "")
    pid = _PID_RE.search(text or "")
    return (
        vid.group(1).upper() if vid else None,
        pid.group(1).upper() if pid else None,
    )


def is_synthetic_serial(serial: Optional[str]) -> bool:
    """True if Windows generated the 'serial' (device has no real one).

    Per Microsoft: when the second character of the instance-ID suffix is
    '&', the ID is generated from the port location and is NOT unique to
    the physical device. Such values must never be used as trust anchors.
    """
    return bool(serial) and len(serial) > 1 and serial[1] == "&"


def is_placeholder_serial(serial: Optional[str]) -> bool:
    """True for 'serials' that many unrelated devices share.

    Cheap devices often report values such as 000000000, 0123456789ABCDEF
    or a firmware version (01.00.00). They are real strings, not ones
    Windows made up, but they do not identify one physical device, so
    identity history (spoof detection) must not rely on them.
    """
    text = re.sub(r"[^0-9A-Z]", "", (serial or "").upper())
    if len(text) < 6 or len(set(text)) <= 2:
        return True
    return text in ("0123456789", "0123456789ABCDEF", "123456789",
                    "1234567890", "ABCDEF")


_STORAGE_CHILD_PREFIXES = ("USBSTOR\\DISK", "USBSTOR\\CDROM",
                           "SCSI\\DISK", "SCSI\\CDROM")  # SCSI\ = UASP drives


def is_storage_child(instance_id, pnp_class=None) -> bool:
    """True if a child device of a USB device is a disk/optical drive.

    Uses the PnP class when known, and falls back to the instance-ID
    prefix (case-insensitively) when the class lookup came back empty.
    """
    if (pnp_class or "").lower() in _STORAGE_CLASSES - {"wpd"}:
        return True
    return (instance_id or "").upper().startswith(_STORAGE_CHILD_PREFIXES)


def classify(device_class: Optional[str], name: Optional[str] = None) -> str:
    cls = (device_class or "").lower()
    if cls in _STORAGE_CLASSES:
        return "storage"
    if cls in _HID_CLASSES:
        return "hid"
    if "hub" in (name or "").lower():
        return "hub"
    return "other"


@dataclass
class USBDevice:
    vid: Optional[str] = None
    pid: Optional[str] = None
    serial: Optional[str] = None
    name: Optional[str] = None
    device_class: Optional[str] = None
    device_type: str = "other"
    instance_id: Optional[str] = None
    interface_path: Optional[str] = None
    # Instance IDs of child disk devices; these are what gets disabled
    # when a storage device is blocked (the USB parent is left alone).
    storage_instance_ids: Tuple[str, ...] = field(default_factory=tuple)
    # Lower-case PnP classes of HID-type child devices (hidclass, keyboard,
    # mouse). A storage device that also has these is a BadUSB indicator.
    hid_classes: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def serial_is_synthetic(self) -> bool:
        return is_synthetic_serial(self.serial)

    @property
    def has_trusted_serial(self) -> bool:
        return bool(self.serial) and not self.serial_is_synthetic

    @property
    def has_unique_serial(self) -> bool:
        """A real serial that is also specific enough to track identity."""
        return self.has_trusted_serial and not is_placeholder_serial(self.serial)

    @property
    def has_hid_interface(self) -> bool:
        return self.device_type == "hid" or bool(self.hid_classes)

    @property
    def has_keyboard(self) -> bool:
        return "keyboard" in self.hid_classes

    @property
    def is_storage(self) -> bool:
        return self.device_type == "storage"

    def with_updates(self, **changes) -> "USBDevice":
        return replace(self, **changes)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["storage_instance_ids"] = list(self.storage_instance_ids)
        data["hid_classes"] = list(self.hid_classes)
        data["serial_is_synthetic"] = self.serial_is_synthetic
        return data

    def label(self) -> str:
        return (
            f"{self.name or 'Unknown device'} "
            f"[VID:{self.vid or '?'} PID:{self.pid or '?'} "
            f"SN:{self.serial or 'none'}]"
        )


def from_interface_path(path: str) -> USBDevice:
    r"""Build a device from a Windows device-interface path.

    Example: \\?\USB#VID_0781&PID_5567#4C530001230804121361#{a5dcbf10-...}
    """
    vid, pid = extract_vid_pid(path)
    cleaned = (path or "").replace("\\\\?\\", "", 1)
    parts = cleaned.split("#")

    serial = parts[2] if len(parts) >= 3 and parts[2] else None
    instance_id = None
    if len(parts) >= 3:
        instance_id = f"{parts[0]}\\{parts[1]}\\{parts[2]}"

    return USBDevice(
        vid=vid,
        pid=pid,
        serial=serial.upper() if serial else None,
        instance_id=instance_id,
        interface_path=path,
    )


def from_pnp_entry(entry: dict) -> USBDevice:
    """Build a device from a Get-PnpDevice record (USB\\VID_* entries)."""
    instance_id = entry.get("InstanceId") or ""
    vid, pid = extract_vid_pid(instance_id)
    parts = instance_id.split("\\")
    serial = parts[2].upper() if len(parts) >= 3 and parts[2] else None
    return USBDevice(
        vid=vid,
        pid=pid,
        serial=serial,
        name=entry.get("FriendlyName"),
        device_class=entry.get("Class"),
        device_type=classify(entry.get("Class"), entry.get("FriendlyName")),
        instance_id=instance_id,
    )