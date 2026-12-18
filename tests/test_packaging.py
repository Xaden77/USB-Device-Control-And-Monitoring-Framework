"""The packaged .exe has no Python or main.py: check the command lines
used to start the monitor when the program is frozen by PyInstaller."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import autostart


class PackagingTests(unittest.TestCase):
    def test_autostart_prefers_windowed_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp) / "usbfw.exe"
            gui = Path(tmp) / "usbfw-gui.exe"
            cli.write_bytes(b"")
            with mock.patch.object(sys, "frozen", True, create=True), \
                    mock.patch.object(sys, "executable", str(cli)):
                self.assertEqual(autostart.monitor_command(), [str(cli), "run"])
                gui.write_bytes(b"")
                self.assertEqual(autostart.monitor_command(), [str(gui), "run"])

    def test_gui_starts_monitor_through_the_exe_when_frozen(self):
        try:
            import gui
        except Exception as exc:          # tkinter-free import should work
            self.fail(f"gui import failed: {exc}")
        with tempfile.TemporaryDirectory() as tmp:
            backend = gui.Backend(Path(tmp) / "p.json", Path(tmp) / "t.db",
                                  adapter_factory=lambda: None)
            src = backend.monitor_command_line()
            self.assertTrue(src[1].endswith("main.py"))
            self.assertEqual(src[-1], "run")
            with mock.patch.object(sys, "frozen", True, create=True), \
                    mock.patch.object(sys, "executable", r"C:\app\usbfw-gui.exe"):
                frozen = backend.monitor_command_line()
            self.assertEqual(frozen[0], r"C:\app\usbfw-gui.exe")
            self.assertNotIn("main.py", " ".join(frozen))
            self.assertEqual(frozen[-1], "run")
            backend.db.close()

    def test_windowed_launcher_dispatches(self):
        import launcher_gui
        with mock.patch.object(sys, "argv", ["usbfw-gui.exe", "verify-log"]), \
                mock.patch("main.main") as cli:
            launcher_gui.main()
            cli.assert_called_once()
        with mock.patch.object(sys, "argv", ["usbfw-gui.exe"]), \
                mock.patch("gui.main") as window:
            launcher_gui.main()
            window.assert_called_once()


if __name__ == "__main__":
    unittest.main()