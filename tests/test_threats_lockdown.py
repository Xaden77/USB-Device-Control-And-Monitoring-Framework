"""Tests for spoofing/BadUSB detection, file-volume auditing with user
attribution, and the USB storage lockdown."""

import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.controller import Controller
from core.device_model import USBDevice, is_placeholder_serial
from core.event_logger import EventLogger
from core.lockdown import StorageLockdown
from core.policy_engine import PolicyEngine, PolicyError
from core.threat_detector import ThreatDetector
from platforms.base import PlatformAdapter
from platforms.windows import enforcer
from storage.database import Database

SERIAL = "4C530001230804121361"


def dev(vid="0781", pid="5581", serial=SERIAL, dtype="storage", hid=(),
        disks=("USBSTOR\\DISK&X\\1",)):
    return USBDevice(vid=vid, pid=pid, serial=serial, device_type=dtype,
                     name="Dev", instance_id=f"USB\\VID_{vid}&PID_{pid}\\{serial}",
                     hid_classes=tuple(hid),
                     storage_instance_ids=disks if dtype == "storage" else ())


class FakeAdapter(PlatformAdapter):
    def __init__(self, present=(), privileged=True):
        self.present = list(present)
        self.privileged = privileged
        self.blocked = []
        self.locked = False
        self.lock_calls = 0

    def run_monitor(self, on_event): pass
    def identify(self, device): return device
    def list_present_devices(self): return list(self.present)
    def list_usb_volumes(self): return []
    def is_privileged(self): return self.privileged
    def block(self, i): self.blocked.append(i); return True, "ok"
    def unblock(self, i): self.blocked.remove(i); return True, "ok"
    def current_user(self): return "PC\\alice"

    def lock_storage(self):
        self.lock_calls += 1
        self.locked = True
        return True, "drivers off", {"service_start": {"USBSTOR": 3}}

    def unlock_storage(self, token):
        assert token == {"service_start": {"USBSTOR": 3}}
        self.locked = False
        return True, "drivers on"

    def storage_locked(self): return self.locked


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "t.db")
        self.logger = EventLogger(self.db, Path(self.tmp.name) / "t.log",
                                  console=False, name="usb_test_new")

    def tearDown(self):
        for h in list(self.logger._log.handlers):
            h.close()
        self.db.close()
        self.tmp.cleanup()

    def controller(self, mode="enforce", adapter=None, **policy):
        cfg = {"mode": mode, "default_action": "block"}
        cfg.update(policy)
        adapter = adapter or FakeAdapter()
        return Controller(PolicyEngine(cfg), adapter, self.logger, self.db), adapter

    def events(self, kind):
        return [e for e in self.db.query_events() if e["event_type"] == kind]

    def reasons(self):
        return {e["details"]["reason"] for e in self.events("suspicious_device")}


# ------------------------------------------------------------ detection

class ThreatTests(Base):
    def test_placeholder_serials(self):
        for s in ("000000000", "01.00.00", "0123456789ABCDEF", "AAAA1"):
            self.assertTrue(is_placeholder_serial(s), s)
        self.assertFalse(is_placeholder_serial(SERIAL))
        self.assertFalse(dev(serial="000000000").has_unique_serial)

    def test_badusb_storage_with_keyboard_is_blocked_even_if_allowlisted(self):
        c, a = self.controller(allowlist=[{"vid": "0781", "pid": "5581",
                                           "serial": SERIAL}])
        c.handle_arrival(dev(hid=("hidclass", "keyboard")), identified=True)
        self.assertIn("badusb_combo", self.reasons())
        decision = self.events("authorization_decision")[-1]
        self.assertEqual(decision["details"]["action"], "block")
        self.assertEqual(decision["details"]["list"], "threat")
        self.assertEqual(a.blocked, ["USBSTOR\\DISK&X\\1"])

    def test_block_on_spoof_can_be_turned_off(self):
        c, a = self.controller(
            allowlist=[{"vid": "0781", "pid": "5581", "serial": SERIAL}],
            threat_detection={"block_on_spoof": False})
        c.handle_arrival(dev(hid=("keyboard",)), identified=True)
        self.assertIn("badusb_combo", self.reasons())   # still alerted
        self.assertEqual(a.blocked, [])

    def test_serial_reused_under_other_vid_pid(self):
        c, _ = self.controller(mode="audit")
        c.handle_arrival(dev(), identified=True)
        c.handle_arrival(dev(vid="1234", pid="ABCD"), identified=True)
        alerts = self.events("suspicious_device")
        self.assertEqual([e["details"]["reason"] for e in alerts],
                         ["serial_identity_mismatch"])
        self.assertIn("Suspicious device with spoofed serial detected",
                      alerts[0]["details"]["message"])

    def test_allowlisted_serial_with_wrong_vid_pid(self):
        c, a = self.controller(allowlist=[{"vid": "0781", "pid": "5581",
                                           "serial": SERIAL}])
        c.handle_arrival(dev(vid="DEAD", pid="BEEF"), identified=True)
        self.assertIn("allowlist_serial_spoof", self.reasons())
        self.assertEqual(len(a.blocked), 1)

    def test_known_stick_that_gains_keyboard(self):
        c, _ = self.controller(mode="audit")
        c.handle_arrival(dev(), identified=True)
        c.handle_arrival(dev(dtype="hid", hid=("keyboard",)), identified=True)
        self.assertIn("capability_change", self.reasons())

    def test_old_misclassified_history_does_not_false_alarm(self):
        # Your database has the SanDisk logged as 'other' before a bug fix.
        self.db.add_event("device_connected", device=dev(dtype="other").to_dict())
        c, _ = self.controller(mode="audit")
        c.handle_arrival(dev(), identified=True)
        self.assertEqual(self.events("suspicious_device"), [])

    def test_placeholder_serial_shared_by_devices_is_not_spoofing(self):
        c, _ = self.controller(mode="audit")
        c.handle_arrival(dev(serial="000000000", dtype="other"), identified=True)
        c.handle_arrival(dev(vid="0E8D", pid="223C", serial="000000000",
                             dtype="other"), identified=True)
        self.assertEqual(self.events("suspicious_device"), [])

    def test_new_keyboard_alerts_live_but_not_at_startup(self):
        c, _ = self.controller(mode="audit")
        kb = dev(vid="046D", pid="C31C", serial="KB1234567", dtype="hid",
                 hid=("hidclass", "keyboard"))
        c.handle_arrival(kb, identified=True, startup=True)
        self.assertEqual(self.events("suspicious_device"), [])
        new_kb = dev(vid="05AC", pid="0250", serial="X9Y8Z7W6", dtype="hid",
                     hid=("keyboard",))
        c.handle_arrival(new_kb, identified=True)
        found = self.events("suspicious_device")
        self.assertEqual([e["details"]["reason"] for e in found], ["new_hid"])
        self.assertEqual(found[0]["severity"], "alert")
        c.handle_arrival(new_kb, identified=True)          # seen now: quiet
        self.assertEqual(len(self.events("suspicious_device")), 1)
        self.assertEqual(c.adapter.blocked, [])            # HID never blocked

    def test_detection_can_be_disabled(self):
        d = ThreatDetector(self.db)
        p = PolicyEngine({"threat_detection": {"enabled": False}})
        self.assertEqual(d.inspect(dev(hid=("keyboard",)), p), [])

    def test_policy_validation(self):
        with self.assertRaises(PolicyError):
            PolicyEngine({"threat_detection": {"enabled": "yes"}})
        with self.assertRaises(PolicyError):
            PolicyEngine({"suspicious_activity": {"large_file_mb": -1}})


# ------------------------------------------------------- file auditing

try:
    import watchdog  # noqa: F401
    HAVE_WATCHDOG = True
except ImportError:
    HAVE_WATCHDOG = False


@unittest.skipUnless(HAVE_WATCHDOG, "watchdog not installed")
class FileVolumeTests(Base):
    def monitor(self, **suspicious):
        from auditing.file_monitor import FileMonitor
        cfg = {"burst_threshold": 1000, "large_file_mb": 1,
               "volume_threshold_mb": 3, "volume_window_seconds": 60}
        cfg.update(suspicious)
        return FileMonitor(self.logger, {}, cfg,
                           user_provider=lambda: "PC\\alice")

    def test_user_recorded_and_growth_counted_once(self):
        fm = self.monitor()
        root = Path(self.tmp.name)
        f = root / "a.bin"
        # One copy emits created + many modified events as the file grows.
        for size in (0, 512 * 1024, 900 * 1024, 900 * 1024, 900 * 1024):
            f.write_bytes(b"x" * size)
            fm.handle(str(root), "file_created" if size == 0 else
                      "file_modified", str(f))
        fm.stop()
        files = self.events("file_created") + self.events("file_modified")
        self.assertTrue(all(e["details"]["user"] == "PC\\alice" for e in files))
        self.assertEqual(self.events("suspicious_activity"), [])  # 0.9 MB

    def test_large_file_and_bulk_volume(self):
        fm = self.monitor()
        root = Path(self.tmp.name)
        for i in range(4):
            f = root / f"f{i}.bin"
            f.write_bytes(b"x" * (1024 * 1024 + 1))
            fm.handle(str(root), "file_created", str(f))
        # renaming on the drive is not new data
        os.replace(root / "f0.bin", root / "g0.bin")
        fm.handle(str(root), "file_moved", str(root / "f0.bin"),
                  dest=str(root / "g0.bin"))
        fm.stop()
        reasons = [e["details"]["reason"]
                   for e in self.events("suspicious_activity")]
        self.assertEqual(reasons.count("large_file"), 4)
        self.assertEqual(reasons.count("bulk_volume"), 1)
        bulk = [e for e in self.events("suspicious_activity")
                if e["details"]["reason"] == "bulk_volume"][0]
        self.assertEqual(bulk["details"]["user"], "PC\\alice")
        self.assertGreaterEqual(bulk["details"]["bytes"], 3 * 1024 * 1024)

    def test_live_watch_records_user(self):
        fm = self.monitor()
        usb = Path(self.tmp.name) / "usb"
        usb.mkdir()
        fm.sync({str(usb)})
        time.sleep(0.5)
        (usb / "note.txt").write_text("hi")
        time.sleep(1.5)
        fm.stop()
        created = self.events("file_created")
        self.assertTrue(created)
        self.assertEqual(created[0]["details"]["user"], "PC\\alice")


# ------------------------------------------------------------ lockdown

class LockdownTests(Base):
    def make(self, present=(), privileged=True, clock=None):
        adapter = FakeAdapter(present, privileged)
        lock = StorageLockdown(adapter, self.db, self.logger,
                               clock=clock or (lambda: datetime.now(timezone.utc)))
        return lock, adapter

    def test_on_disables_connected_and_off_restores_only_its_own(self):
        lock, a = self.make(present=[dev(), dev(dtype="hid", disks=())])
        self.db.add_blocked("USBSTOR\\POLICY\\9", {}, reason="policy")
        a.blocked.append("USBSTOR\\POLICY\\9")
        ok, msg = lock.enable(minutes=30)
        self.assertTrue(ok, msg)
        self.assertTrue(a.locked)
        self.assertEqual(lock.status()["disabled_disks"], 1)
        self.assertIn("USBSTOR\\DISK&X\\1", a.blocked)
        ok, _ = lock.disable()
        self.assertTrue(ok)
        self.assertFalse(a.locked)
        self.assertEqual(a.blocked, ["USBSTOR\\POLICY\\9"])   # policy block kept
        self.assertFalse(lock.status()["active"])

    def test_keep_connected(self):
        lock, a = self.make(present=[dev()])
        lock.enable(include_connected=False)
        self.assertEqual(a.blocked, [])

    def test_expiry(self):
        now = [datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)]
        lock, a = self.make(clock=lambda: now[0])
        lock.enable(minutes=15)
        self.assertFalse(lock.check_expiry())
        now[0] += timedelta(minutes=16)
        self.assertTrue(lock.check_expiry())
        self.assertFalse(a.locked)
        off = [e for e in self.events("storage_lockdown")
               if e["details"].get("action") == "off"]
        self.assertEqual(off[0]["details"]["reason"], "expired")

    def test_second_on_extends_instead_of_relocking(self):
        lock, a = self.make()
        lock.enable(minutes=10)
        lock.enable(minutes=60)
        self.assertEqual(a.lock_calls, 1)
        self.assertIsNotNone(lock.until())

    def test_needs_admin(self):
        lock, a = self.make(privileged=False)
        ok, msg = lock.enable()
        self.assertFalse(ok)
        self.assertFalse(a.locked)

    def test_restore_command_does_not_undo_active_lockdown(self):
        c, a = self.controller(adapter=FakeAdapter(present=[dev()]))
        c.lockdown.enable()
        self.assertEqual(c.restore_blocked(), 0)
        self.assertEqual(len(a.blocked), 1)

    def test_arrival_during_lockdown_is_logged(self):
        c, _ = self.controller(mode="audit")
        c.lockdown.enable()
        c.handle_arrival(dev(), identified=True)
        self.assertEqual(len(self.events("lockdown_blocked")), 1)

    def test_monitor_tick_lifts_expired_lockdown(self):
        c, a = self.controller()
        c.lockdown.enable(minutes=1)
        self.db.set_setting("lockdown_until", "2000-01-01T00:00:00+00:00")
        c._queue.put(("tick", None))
        c._queue.put(("stop", None))
        c._work()
        self.assertFalse(a.locked)

    def test_old_database_is_migrated(self):
        import sqlite3
        path = Path(self.tmp.name) / "old.db"
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE blocked_devices (instance_id TEXT PRIMARY "
                    "KEY, vid TEXT, pid TEXT, serial TEXT, name TEXT, "
                    "blocked_at TEXT NOT NULL)")
        con.execute("INSERT INTO blocked_devices VALUES ('X','1','2','3','n','t')")
        con.commit()
        con.close()
        db = Database(path)
        self.assertEqual(db.list_blocked()[0]["reason"], "policy")
        db.close()


class FakeReg:
    """Stands in for winreg so the registry logic is tested off Windows."""
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD = object(), 2, 4

    def __init__(self, values):
        self.values = dict(values)

    class _Key:
        def __init__(self, name): self.name = name
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def OpenKey(self, hive, path, *args):
        name = path.rsplit("\\", 1)[1]
        if name not in self.values:
            raise FileNotFoundError(path)
        return self._Key(name)

    def QueryValueEx(self, key, value):
        return self.values[key.name], self.REG_DWORD

    def SetValueEx(self, key, value, reserved, kind, data):
        self.values[key.name] = data


class RegistryTests(unittest.TestCase):
    def test_lock_and_restore_original_values(self):
        reg = FakeReg({"USBSTOR": 3})          # UASPStor absent on this PC
        ok, msg, token = enforcer.lock_storage_drivers(reg, lambda: True)
        self.assertTrue(ok, msg)
        self.assertEqual(reg.values, {"USBSTOR": 4})
        self.assertTrue(enforcer.storage_drivers_locked(reg))
        token = json.loads(json.dumps(token))   # survives the database
        ok, _ = enforcer.unlock_storage_drivers(token, reg, lambda: True)
        self.assertTrue(ok)
        self.assertEqual(reg.values, {"USBSTOR": 3})

    def test_previously_disabled_service_stays_disabled(self):
        reg = FakeReg({"USBSTOR": 4, "UASPStor": 3})   # e.g. Group Policy
        _, _, token = enforcer.lock_storage_drivers(reg, lambda: True)
        enforcer.unlock_storage_drivers(token, reg, lambda: True)
        self.assertEqual(reg.values, {"USBSTOR": 4, "UASPStor": 3})

    def test_requires_admin(self):
        reg = FakeReg({"USBSTOR": 3})
        ok, _, _ = enforcer.lock_storage_drivers(reg, lambda: False)
        self.assertFalse(ok)
        self.assertEqual(reg.values, {"USBSTOR": 3})


if __name__ == "__main__":
    unittest.main(verbosity=2)