import csv
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditing.report_generator import ReportGenerator
from core.controller import Controller
from core.device_model import (USBDevice, from_interface_path,
                               is_synthetic_serial)
from core.event_logger import EventLogger
from core.policy_engine import PolicyEngine, PolicyError
from platforms.base import PlatformAdapter
from storage.database import Database

PATH = r"\\?\USB#VID_0781&PID_5567#4C530001230804121361#{a5dcbf10-6530-11d2-901f-00c04fb951ed}"


def storage(serial="ABC123", vid="0781", pid="5567"):
    return USBDevice(vid=vid, pid=pid, serial=serial, device_type="storage",
                     name="Test Drive", instance_id=f"USB\\VID_{vid}&PID_{pid}\\{serial}")


class DeviceModelTests(unittest.TestCase):
    def test_interface_path(self):
        d = from_interface_path(PATH)
        self.assertEqual((d.vid, d.pid), ("0781", "5567"))
        self.assertEqual(d.serial, "4C530001230804121361")
        self.assertEqual(d.instance_id,
                         "USB\\VID_0781&PID_5567\\4C530001230804121361")

    def test_synthetic_serial(self):
        self.assertTrue(is_synthetic_serial("5&2A3B4C&0&2"))
        self.assertFalse(is_synthetic_serial("4C530001230804121361"))
        d = from_interface_path(r"\\?\USB#VID_1234&PID_ABCD#5&2a3b&0&2#{x}")
        self.assertFalse(d.has_trusted_serial)


class PolicyTests(unittest.TestCase):
    def engine(self, **kw):
        cfg = {"mode": "enforce", "default_action": "block",
               "allowlist": [{"vid": "0781", "pid": "5567", "serial": "abc123"}],
               "blocklist": [{"vid": "DEAD"}]}
        cfg.update(kw)
        return PolicyEngine(cfg)

    def test_allow_match_is_case_insensitive(self):
        self.assertTrue(self.engine().evaluate(storage()).allowed)

    def test_unknown_serial_blocked(self):
        self.assertFalse(self.engine().evaluate(storage(serial="OTHER")).allowed)

    def test_blocklist_beats_allowlist(self):
        e = self.engine(allowlist=[{"vid": "DEAD", "pid": "0001", "serial": "S1"}])
        d = e.evaluate(storage(serial="S1", vid="DEAD", pid="0001"))
        self.assertEqual((d.action, d.list_name), ("block", "blocklist"))

    def test_vid_pid_only_allow_rule_ignored_by_default(self):
        e = self.engine(allowlist=[{"vid": "0781", "pid": "5567"}])
        self.assertTrue(e.warnings)
        self.assertFalse(e.evaluate(storage()).allowed)

    def test_vid_pid_only_allowed_when_opted_in(self):
        e = self.engine(allowlist=[{"vid": "0781", "pid": "5567"}],
                        allow_vid_pid_only_rules=True)
        self.assertTrue(e.evaluate(storage()).allowed)

    def test_synthetic_serial_cannot_match_serial_rule(self):
        e = self.engine(allowlist=[{"serial": "5&2A3B4C&0&2"}])
        self.assertFalse(e.evaluate(storage(serial="5&2A3B4C&0&2")).allowed)

    def test_non_storage_not_controlled(self):
        kb = USBDevice(vid="046D", pid="C31C", serial="K1", device_type="hid")
        self.assertTrue(self.engine().evaluate(kb).allowed)

    def test_invalid_config(self):
        with self.assertRaises(PolicyError):
            PolicyEngine({"mode": "nonsense"})
        with self.assertRaises(PolicyError):
            PolicyEngine({"blocklist": [{"vid": "ZZZZ"}]})

    def test_default_policy_is_safe(self):
        # storage/policies.json is per-machine and not in git; a fresh clone
        # starts from DEFAULT_POLICY (written on first run by main.py).
        from core.policy_store import DEFAULT_POLICY
        p = PolicyEngine(DEFAULT_POLICY)
        self.assertEqual(p.mode, "audit")
        self.assertEqual(p.default_action, "block")
        self.assertEqual((p.allowlist, p.blocklist), ([], []))
        self.assertEqual(p.warnings, [])


class DatabaseTests(unittest.TestCase):
    def test_chain_detects_tampering(self):
        db = Database(":memory:")
        for i in range(3):
            db.add_event("x", details={"n": i})
        self.assertEqual(db.verify_chain(), (True, None))
        db._conn.execute("UPDATE events SET severity='info', event_type='y' WHERE id=2")
        db._conn.commit()
        self.assertEqual(db.verify_chain(), (False, 2))

    def test_chain_detects_deletion(self):
        db = Database(":memory:")
        for _ in range(3):
            db.add_event("x")
        db._conn.execute("DELETE FROM events WHERE id=2")
        db._conn.commit()
        self.assertFalse(db.verify_chain()[0])


class FakeAdapter(PlatformAdapter):
    def __init__(self, privileged=True):
        self.privileged, self.blocked, self.volumes = privileged, [], []

    def run_monitor(self, on_event): pass
    def identify(self, device):
        return device.with_updates(
            name="Fake", device_type="storage",
            storage_instance_ids=("USBSTOR\\DISK&X\\1",))
    def list_present_devices(self): return []
    def list_usb_volumes(self): return self.volumes
    def is_privileged(self): return self.privileged
    def block(self, i): self.blocked.append(i); return True, "ok"
    def unblock(self, i): self.blocked.remove(i); return True, "ok"


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "t.db")
        self.logger = EventLogger(self.db, Path(self.tmp.name) / "t.log",
                                  console=False, name="usb_test")

    def tearDown(self):
        for h in list(self.logger._log.handlers):
            h.close()
        self.db.close()
        self.tmp.cleanup()

    def make(self, mode):
        adapter = FakeAdapter()
        policy = PolicyEngine({"mode": mode, "default_action": "block"})
        return Controller(policy, adapter, self.logger, self.db), adapter

    def types(self):
        return [e["event_type"] for e in self.db.query_events()]

    def test_audit_mode_never_blocks(self):
        c, a = self.make("audit")
        c.handle_arrival(from_interface_path(PATH))
        self.assertEqual(a.blocked, [])
        self.assertIn("unauthorized_attempt", self.types())

    def test_enforce_mode_blocks_and_restores(self):
        c, a = self.make("enforce")
        c.handle_arrival(from_interface_path(PATH))
        self.assertEqual(a.blocked, ["USBSTOR\\DISK&X\\1"])
        self.assertEqual(len(self.db.list_blocked()), 1)
        self.assertEqual(c.restore_blocked(), 1)
        self.assertEqual(a.blocked, [])
        self.assertEqual(self.db.list_blocked(), [])
        self.assertTrue(self.db.verify_chain()[0])

    def test_never_blocks_hid(self):
        c, a = self.make("enforce")
        c.policy.blocklist = PolicyEngine(
            {"blocklist": [{"vid": "046D"}]}).blocklist
        kb = USBDevice(vid="046D", pid="C31C", serial="K1", device_type="hid")
        c.adapter.identify = lambda d: d
        c.handle_arrival(kb)
        self.assertEqual(a.blocked, [])
        self.assertIn("enforcement_skipped", self.types())

    def test_report_outputs(self):
        c, _ = self.make("audit")
        evil = from_interface_path(r"\\?\USB#VID_0781&PID_5567#=cmd|calc#{x}")
        c.handle_arrival(evil)
        gen = ReportGenerator(self.db)
        csv_path = Path(self.tmp.name) / "r.csv"
        html_path = Path(self.tmp.name) / "r.html"
        self.assertGreater(gen.export_csv(csv_path), 0)
        gen.export_html(html_path)
        with open(csv_path, encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        serials = {r["serial"] for r in rows if r["serial"]}
        self.assertEqual(serials, {"'=CMD|CALC"})  # formula neutralised
        page = html_path.read_text(encoding="utf-8")
        self.assertIn("hash chain verified", page)
        self.assertNotIn("<script", page)


try:
    import watchdog  # noqa: F401
    HAVE_WATCHDOG = True
except ImportError:
    HAVE_WATCHDOG = False


@unittest.skipUnless(HAVE_WATCHDOG, "watchdog not installed")
class FileMonitorTests(unittest.TestCase):
    def test_detects_create_hash_and_sensitive(self):
        from auditing.file_monitor import FileMonitor
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "t.db")
            logger = EventLogger(db, Path(tmp) / "t.log", console=False,
                                 name="usb_test_fm")
            usb = Path(tmp) / "usbroot"
            usb.mkdir()
            fm = FileMonitor(logger, {"hash_files": True},
                             {"sensitive_extensions": [".kdbx"],
                              "burst_threshold": 3, "burst_window_seconds": 30})
            fm.sync({str(usb)})
            time.sleep(0.5)
            (usb / "vault.kdbx").write_bytes(b"secret")
            for i in range(4):
                (usb / f"f{i}.txt").write_text("x" * i)
            time.sleep(2)
            fm.stop()
            ev = db.query_events()
            kinds = {e["event_type"] for e in ev}
            self.assertIn("file_created", kinds)
            self.assertIn("suspicious_activity", kinds)
            reasons = {e["details"].get("reason") for e in ev
                       if e["event_type"] == "suspicious_activity"}
            self.assertEqual(reasons, {"sensitive_extension", "burst_activity"})
            self.assertTrue(any("sha256" in e["details"] for e in ev))
            for h in list(logger._log.handlers):
                h.close()
            db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)