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
