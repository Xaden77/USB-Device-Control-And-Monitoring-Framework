
import ctypes
import logging
import json
import subprocess
import re
import sys
import time
import uuid
from ctypes import wintypes

# --------------------------------------------------
# Platform validation
# --------------------------------------------------

if sys.platform != "win32":
    raise SystemExit(
        "This initial USB monitor supports Windows only."
    )

# --------------------------------------------------
# Windows constants
# --------------------------------------------------

WM_DESTROY = 0x0002
WM_QUIT = 0x0012
WM_DEVICECHANGE = 0x0219

DBT_DEVICEARRIVAL = 0x8000
DBT_DEVICEREMOVECOMPLETE = 0x8004
DBT_DEVTYP_DEVICEINTERFACE = 0x00000005

DEVICE_NOTIFY_WINDOW_HANDLE = 0x00000000
PM_REMOVE = 0x0001

USB_DEVICE_GUID = (
    "{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
)

LRESULT = ctypes.c_ssize_t

# --------------------------------------------------
# Logging configuration
# --------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(
            "usb_activity.log",
            encoding="utf-8",
        ),
    ],
)

# --------------------------------------------------
# Windows API setup
# --------------------------------------------------

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

user32.DefWindowProcW.argtypes = [
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
]
user32.DefWindowProcW.restype = LRESULT

user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.PostQuitMessage.restype = None

user32.RegisterClassW.argtypes = [ctypes.c_void_p]
user32.RegisterClassW.restype = wintypes.ATOM

user32.CreateWindowExW.argtypes = [
    wintypes.DWORD,
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    wintypes.HWND,
    wintypes.HMENU,
    wintypes.HINSTANCE,
    ctypes.c_void_p,
]
user32.CreateWindowExW.restype = wintypes.HWND

user32.RegisterDeviceNotificationW.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    wintypes.DWORD,
]
user32.RegisterDeviceNotificationW.restype = wintypes.HANDLE

user32.UnregisterDeviceNotification.argtypes = [
    wintypes.HANDLE
]
user32.UnregisterDeviceNotification.restype = wintypes.BOOL

user32.GetMessageW.argtypes = [
    ctypes.POINTER(wintypes.MSG),
    wintypes.HWND,
    wintypes.UINT,
    wintypes.UINT,
]
user32.GetMessageW.restype = ctypes.c_int

user32.PeekMessageW.argtypes = [
    ctypes.POINTER(wintypes.MSG),
    wintypes.HWND,
    wintypes.UINT,
    wintypes.UINT,
    wintypes.UINT,
]
user32.PeekMessageW.restype = wintypes.BOOL

user32.TranslateMessage.argtypes = [
    ctypes.POINTER(wintypes.MSG)
]
user32.TranslateMessage.restype = wintypes.BOOL

user32.DispatchMessageW.argtypes = [
    ctypes.POINTER(wintypes.MSG)
]
user32.DispatchMessageW.restype = LRESULT

user32.DestroyWindow.argtypes = [wintypes.HWND]
user32.DestroyWindow.restype = wintypes.BOOL

user32.UnregisterClassW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.HINSTANCE,
]
user32.UnregisterClassW.restype = wintypes.BOOL

kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE

# --------------------------------------------------
# Windows structures
# --------------------------------------------------

WNDPROC = ctypes.WINFUNCTYPE(
    LRESULT,
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class DEV_BROADCAST_HDR(ctypes.Structure):
    _fields_ = [
        ("dbch_size", wintypes.DWORD),
        ("dbch_devicetype", wintypes.DWORD),
        ("dbch_reserved", wintypes.DWORD),
    ]


class DEV_BROADCAST_DEVICEINTERFACE(ctypes.Structure):
    _fields_ = [
        ("dbcc_size", wintypes.DWORD),
        ("dbcc_devicetype", wintypes.DWORD),
        ("dbcc_reserved", wintypes.DWORD),
        ("dbcc_classguid", GUID),
        ("dbcc_name", wintypes.WCHAR * 1),
    ]


class DEV_BROADCAST_DEVICEINTERFACE_FILTER(ctypes.Structure):
    _fields_ = [
        ("dbcc_size", wintypes.DWORD),
        ("dbcc_devicetype", wintypes.DWORD),
        ("dbcc_reserved", wintypes.DWORD),
        ("dbcc_classguid", GUID),
    ]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HANDLE),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


# --------------------------------------------------
# Helper functions
# --------------------------------------------------

def parse_guid(value):
    parsed = uuid.UUID(value.strip("{}"))
    return GUID.from_buffer_copy(parsed.bytes_le)


def get_device_path(lparam):
    if not lparam:
        return "Device path unavailable"

    header = ctypes.cast(
        lparam,
        ctypes.POINTER(DEV_BROADCAST_HDR),
    ).contents

    if (
        header.dbch_devicetype
        != DBT_DEVTYP_DEVICEINTERFACE
    ):
        return "Device interface path unavailable"

    name_offset = (
        DEV_BROADCAST_DEVICEINTERFACE.dbcc_name.offset
    )

    max_chars = max(
        0,
        (
            header.dbch_size - name_offset
        ) // ctypes.sizeof(wintypes.WCHAR),
    )

    if max_chars == 0:
        return "Device path unavailable"

    name_address = lparam + name_offset

    return ctypes.wstring_at(
        name_address,
        max_chars,
    ).split("\0", 1)[0]



def extract_vid_pid(device_path):
    """Extract standard hexadecimal VID/PID from a Windows device path."""
    vid_match = re.search(r"VID_([0-9A-F]{4})", device_path, re.IGNORECASE)
    pid_match = re.search(r"PID_([0-9A-F]{4})", device_path, re.IGNORECASE)
    return (
        vid_match.group(1).upper() if vid_match else None,
        pid_match.group(1).upper() if pid_match else None,
    )


def get_present_pnp_devices():
    """Query currently present Windows PnP USB devices."""
    powershell_script = r"""
    Get-PnpDevice -PresentOnly |
    Where-Object {
    $_.InstanceId -like 'USB\VID_*' -or
    $_.InstanceId -like 'USBSTOR\*'
    } |
    Select-Object FriendlyName, InstanceId, Class, Status |
    ConvertTo-Json -Depth 3
    """

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command", powershell_script],
            capture_output=True,
            text=True,
            timeout=8,
            check=True,
        )
        output = result.stdout.strip()
        if not output:
            return []
        parsed = json.loads(output)
        return parsed if isinstance(parsed, list) else [parsed]
    except (subprocess.SubprocessError, json.JSONDecodeError) as exc:
        logging.warning("Could not query Windows PnP devices: %s", exc)
        return []


def log_device_details(device_path):
    """Log matching Windows PnP details for a USB interface path."""
    vid, pid = extract_vid_pid(device_path)
    if not vid or not pid:
        logging.info("VID/PID unavailable in interface path.")
        return

    candidates = []
    for device in get_present_pnp_devices():
        candidate_vid, candidate_pid = extract_vid_pid(
            device.get("InstanceId", "")
        )
        if candidate_vid == vid and candidate_pid == pid:
            candidates.append(device)

    if not candidates:
        logging.info("USB identifiers | VID: %s | PID: %s | "
                     "PnP device details not found yet", vid, pid)
        return

    candidates.sort(
        key=lambda item: 0 if (item.get("Class") or "").lower() == "diskdrive" else 1
    )
    for device in candidates:
        logging.info(
            "USB details | Name: %s | Class: %s | Status: %s | "
            "VID: %s | PID: %s | Instance ID: %s",
            device.get("FriendlyName") or "Unknown",
            device.get("Class") or "Unknown",
            device.get("Status") or "Unknown",
            vid,
            pid,
            device.get("InstanceId") or "Unknown",
        )


# --------------------------------------------------
# Main USB monitor
# --------------------------------------------------

def main():
    class_name = "USBFrameworkWindow"
    instance = kernel32.GetModuleHandleW(None)

    def window_proc(hwnd, message, wparam, lparam):
        if message == WM_DEVICECHANGE:
            if wparam in (
                DBT_DEVICEARRIVAL,
                DBT_DEVICEREMOVECOMPLETE,
            ):
                event = (
                    "USB device arrival"
                    if wparam == DBT_DEVICEARRIVAL
                    else "USB device removal"
                )

                path = get_device_path(lparam)

                logging.info("%s | %s", event, path)

                if wparam == DBT_DEVICEARRIVAL:
                    log_device_details(path)

            # Device-change messages are processed.
            return 0

        if message == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0

        return user32.DefWindowProcW(
            hwnd,
            message,
            wparam,
            lparam,
        )

    # Keep callback alive while Windows uses it.
    callback = WNDPROC(window_proc)

    window_class = WNDCLASSW()
    window_class.lpfnWndProc = callback
    window_class.hInstance = instance
    window_class.lpszClassName = class_name

    atom = user32.RegisterClassW(
        ctypes.byref(window_class)
    )

    if not atom:
        raise ctypes.WinError(ctypes.get_last_error())

    hwnd = user32.CreateWindowExW(
        0,
        class_name,
        "USB Security Monitor",
        0,
        0,
        0,
        0,
        0,
        None,
        None,
        instance,
        None,
    )

    if not hwnd:
        user32.UnregisterClassW(class_name, instance)
        raise ctypes.WinError(ctypes.get_last_error())

    notification = None

    try:
        device_filter = (
            DEV_BROADCAST_DEVICEINTERFACE_FILTER()
        )

        device_filter.dbcc_size = ctypes.sizeof(
            device_filter
        )
        device_filter.dbcc_devicetype = (
            DBT_DEVTYP_DEVICEINTERFACE
        )
        device_filter.dbcc_classguid = parse_guid(
            USB_DEVICE_GUID
        )

        notification = (
            user32.RegisterDeviceNotificationW(
                hwnd,
                ctypes.cast(
                    ctypes.byref(device_filter),
                    ctypes.c_void_p,
                ),
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        )

        if not notification:
            raise ctypes.WinError(
                ctypes.get_last_error()
            )

        logging.info(
            "USB monitor started. Press Ctrl+C to stop."
        )

        message = wintypes.MSG()

        while True:
            # Non-blocking message polling lets Python
            # process Ctrl+C between polls.
            result = user32.PeekMessageW(
                ctypes.byref(message),
                None,
                0,
                0,
                PM_REMOVE,
            )

            if result:
                if message.message == WM_QUIT:
                    break

                user32.TranslateMessage(
                    ctypes.byref(message)
                )

                user32.DispatchMessageW(
                    ctypes.byref(message)
                )
            else:
                time.sleep(0.05)

    except KeyboardInterrupt:
        logging.info("Stopping USB monitor.")

    finally:
        if notification:
            user32.UnregisterDeviceNotification(
                notification
            )

        user32.DestroyWindow(hwnd)
        user32.UnregisterClassW(class_name, instance)

        logging.info("USB monitor stopped.")


if __name__ == "__main__":
    main()