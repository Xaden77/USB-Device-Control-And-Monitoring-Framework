"""Who is signed in at the console (Windows Terminal Services API).

The monitor usually runs as a scheduled task or an elevated process, so
the account it runs as is not necessarily the person at the keyboard.
WTSGetActiveConsoleSessionId + WTSQuerySessionInformationW report the user
of the active console session, which is what an auditor means by "who".
"""

import ctypes
import getpass
from ctypes import wintypes

_WTS_CURRENT_SERVER_HANDLE = None
_WTS_USER_NAME = 5
_WTS_DOMAIN_NAME = 7
_NO_SESSION = 0xFFFFFFFF


def _query(session_id: int, info_class: int) -> str:
    wtsapi32 = ctypes.WinDLL("wtsapi32")
    buffer = wintypes.LPWSTR()
    size = wintypes.DWORD()
    ok = wtsapi32.WTSQuerySessionInformationW(
        _WTS_CURRENT_SERVER_HANDLE, wintypes.DWORD(session_id), info_class,
        ctypes.byref(buffer), ctypes.byref(size))
    if not ok:
        return ""
    try:
        return buffer.value or ""
    finally:
        wtsapi32.WTSFreeMemory(buffer)


def console_user() -> str:
    """DOMAIN\\user of the active console session, falling back to the
    account this process runs as; 'nobody signed in' when the console is
    at the logon screen."""
    try:
        kernel32 = ctypes.WinDLL("kernel32")
        session_id = kernel32.WTSGetActiveConsoleSessionId()
        if session_id != _NO_SESSION:
            user = _query(session_id, _WTS_USER_NAME)
            if not user:
                return "nobody signed in"
            domain = _query(session_id, _WTS_DOMAIN_NAME)
            return f"{domain}\\{user}" if domain else user
    except (AttributeError, OSError):
        pass
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"