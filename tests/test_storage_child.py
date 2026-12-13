import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.device_model import is_storage_child


class StorageChildTests(unittest.TestCase):
    def test_mixed_case_usbstor_without_class(self):
        # Exactly what Windows reported for a real SanDisk stick.
        self.assertTrue(is_storage_child(
            "USBSTOR\\Disk&Ven__USB&Prod__SanDisk_3.2Gen1&Rev_1.00\\0901108ff126", None))

    def test_by_class(self):
        self.assertTrue(is_storage_child("X\\Y", "DiskDrive"))
        self.assertTrue(is_storage_child("X\\Y", "cdrom"))

    def test_uasp_scsi_disk(self):
        self.assertTrue(is_storage_child("SCSI\\Disk&Ven_ASMT&Prod_2115\\000000123", None))

    def test_not_storage(self):
        self.assertFalse(is_storage_child("HID\\VID_046D&PID_C31C\\7&1", "HIDClass"))
        self.assertFalse(is_storage_child("USB\\VID_0E8D&PID_223C&MI_00\\6&2", "Bluetooth"))
        self.assertFalse(is_storage_child(None, None))
        self.assertFalse(is_storage_child("WPDBUSENUM\\X", "WPD"))


if __name__ == "__main__":
    unittest.main()
    