import sys


def get_adapter():
    """Return the PlatformAdapter for the running OS."""
    if sys.platform == "win32":
        from platforms.windows.adapter import WindowsAdapter
        return WindowsAdapter()
    if sys.platform.startswith("linux"):
        raise SystemExit(
            "Linux support is planned for Phase 6 and is not implemented yet."
        )
    raise SystemExit(f"Unsupported platform: {sys.platform}")
