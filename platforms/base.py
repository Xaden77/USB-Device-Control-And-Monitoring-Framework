"""Interface every OS adapter implements (the 'Platform Abstraction' layer)."""

from abc import ABC, abstractmethod
import getpass
from typing import Callable, List, Optional, Tuple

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

    # ---- optional capabilities (defaults: generic / unsupported) ----

    def current_user(self) -> str:
        """The user signed in at the machine (who is at the keyboard).

        Default: the account this process runs as. Adapters override this
        with the interactive session's user where the OS can report it.
        """
        try:
            return getpass.getuser()
        except Exception:
            return "unknown"

    def lock_storage(self) -> Tuple[bool, str, dict]:
        """Stop the OS from loading USB storage drivers, machine-wide.

        Returns (success, message, restore_token); pass the token back to
        unlock_storage() so the previous configuration is restored exactly.
        """
        return False, "USB storage lockdown is not supported on this platform", {}

    def unlock_storage(self, token: dict) -> Tuple[bool, str]:
        return False, "USB storage lockdown is not supported on this platform"

    def storage_locked(self) -> Optional[bool]:
        """True/False if known, None if this platform cannot tell."""
        return None