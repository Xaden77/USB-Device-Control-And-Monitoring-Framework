"""Windows implementation of PlatformAdapter."""

import time
from typing import List, Tuple

from core import device_model
from core.device_model import USBDevice
from platforms.base import PlatformAdapter, EventCallback
from platforms.windows import enforcer, monitor, pnp


class WindowsAdapter(PlatformAdapter):
    def __init__(self, identify_retries: int = 3, retry_delay: float = 1.0):
        self._retries = identify_retries
        self._delay = retry_delay

    def run_monitor(self, on_event: EventCallback) -> None:
        monitor.run_message_loop(on_event)

    def identify(self, device: USBDevice) -> USBDevice:
        """Fill in name/class and locate child disk devices.

        Child devices can appear a moment after the arrival notification,
        so retry briefly until something shows up.
        """
        if not device.instance_id:
            return device

        info = {"parent": None, "children": [], "failed": False}
        for attempt in range(self._retries):
            info = pnp.get_descendants(device.instance_id)
            if info["children"] or info.get("failed"):
                break  # found something, or retrying a failure is pointless
            if attempt < self._retries - 1:
                time.sleep(self._delay)

        parent = info["parent"] or {}
        name = parent.get("FriendlyName") or device.name
        pnp_class = parent.get("Class") or device.device_class

        disks = tuple(
            c["InstanceId"] for c in info["children"]
            if device_model.is_storage_child(c.get("InstanceId"), c.get("Class"))
        )
        child_classes = {(c.get("Class") or "").lower()
                         for c in info["children"]}

        if disks:
            dtype = "storage"
        elif child_classes & {"hidclass", "keyboard", "mouse"}:
            dtype = "hid"
        else:
            dtype = device_model.classify(pnp_class, name)

        return device.with_updates(
            name=name, device_class=pnp_class,
            device_type=dtype, storage_instance_ids=disks,
        )

    def list_present_devices(self) -> List[USBDevice]:
        devices = []
        for entry in pnp.get_present_usb_entries():
            instance_id = entry.get("InstanceId") or ""
            if "&MI_" in instance_id.upper():
                continue  # interface of a composite device, not a device
            devices.append(device_model.from_pnp_entry(entry))
        return devices

    def list_usb_volumes(self) -> List[str]:
        return pnp.get_usb_volumes()

    def is_privileged(self) -> bool:
        return enforcer.is_admin()

    def block(self, instance_id: str) -> Tuple[bool, str]:
        return enforcer.disable(instance_id)

    def unblock(self, instance_id: str) -> Tuple[bool, str]:
        return enforcer.enable(instance_id)