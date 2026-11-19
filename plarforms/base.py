"""Interface every OS adapter implements (the 'Platform Abstraction' layer)."""

from abc import ABC, abstractmethod
from typing import Callable, List, Tuple

from core.device_model import USBDevice

# on_event(kind, interface_path) where kind is "arrival" or "removal".
EventCallback = Callable[[str, str], None]


class PlatformAdapter(ABC):
    @abstractmethod
    def run_monitor(self, on_event: EventCallback) -> None:
        """Block, calling on_event for each USB arrival/removal. Must
        return promptly from the callback and exit on KeyboardInterrupt."""

    @abstractmethod
    def identify(self, device: USBDevice) -> USBDevice:
        """Enrich a device (name, class, type, child storage devices)."""

    @abstractmethod
    def list_present_devices(self) -> List[USBDevice]:
        """Devices already connected (used for the startup scan)."""

    @abstractmethod
    def list_usb_volumes(self) -> List[str]:
        """Mounted filesystem roots that live on USB storage."""

    @abstractmethod
    def is_privileged(self) -> bool:
        """True if the process may disable devices."""

    @abstractmethod
    def block(self, instance_id: str) -> Tuple[bool, str]:
        """Disable one device. Returns (success, message)."""

    @abstractmethod
    def unblock(self, instance_id: str) -> Tuple[bool, str]:
        """Re-enable one device. Returns (success, message)."""
