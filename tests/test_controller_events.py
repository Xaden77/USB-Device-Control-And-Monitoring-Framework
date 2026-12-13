import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.controller import Controller
from core.device_model import USBDevice, from_interface_path
from core.event_logger import EventLogger
from core.policy_engine import PolicyEngine
from platforms.base import PlatformAdapter
from storage.database import Database

PATH = r"\\?\USB#VID_0781&PID_5581#ABC123#{a5dcbf10-6530-11d2-901f-00c04fb951ed}"


class Adapter(PlatformAdapter):
    def __init__(self): self.volume_calls = 0
    def run_monitor(self, on_event): pass
    def device_from_event(self, payload): return from_interface_path(payload)
    def identify(self, d): return d.with_updates(name="Stick", device_type="storage")
    def list_present_devices(self): return []
    def list_usb_volumes(self): self.volume_calls += 1; return ["D:\\"]
    def is_privileged(self): return True
    def block(self, i): return True, "ok"
    def unblock(self, i): return True, "ok"


class FakeFiles:
    def __init__(self): self.synced = []
    def sync(self, roots): self.synced.append(set(roots))
    def stop(self): pass


class ControllerEventTests(unittest.TestCase):
    def test_removal_reuses_identified_name_and_volume_event_syncs(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "t.db")
            logger = EventLogger(db, Path(tmp) / "t.log", console=False,
                                 name="usb_test_events")
            adapter, files = Adapter(), FakeFiles()
            c = Controller(PolicyEngine({"mode": "audit"}), adapter, logger, db, files)
            c.handle_arrival(from_interface_path(PATH))
            c.handle_removal(from_interface_path(PATH))
            removed = [e for e in db.query_events()
                       if e["event_type"] == "device_disconnected"][0]
            self.assertEqual(removed["device_name"], "Stick")
            self.assertEqual(removed["device_type"], "storage")
            before = len(files.synced)
            c._queue.put(("volume", ""))
            c._queue.put(("stop", None))
            c._work()
            self.assertEqual(len(files.synced), before + 1)
            for h in list(logger._log.handlers):
                h.close()
            db.close()


if __name__ == "__main__":
    unittest.main()