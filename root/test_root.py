import unittest
from unittest.mock import patch, Mock
import root


class TestInstaller(unittest.TestCase):
    def setUp(self):
        self.p = root.Phone("adb", "fastboot", "TEST123")
        self.props = {
            "ro.serialno": "TEST123", "ro.product.device": "GQ3295RW1",
            "ro.product.cpu.abi": "arm64-v8a", "ro.build.fingerprint": root.BUILD,
            "ro.build.display.id": "GQ3295-RW1_EEA_V14", "ro.boot.vbmeta.digest": root.VBMETA,
            "ro.boot.flash.locked": "0", "ro.boot.vbmeta.device_state": "unlocked",
            "sys.boot_completed": "1", "ro.boot.slot_suffix": "_a"}
        self.p.shell = Mock(side_effect=lambda cmd: "\n".join(
            f"[{k}]: [{v}]" for k, v in self.props.items()) if cmd == "getprop" else "level: 93")
        self.p.adb = Mock()
        self.p.wait_boot = Mock()
        self.values = {"current-slot": "a", "unlocked": "yes", "is-userspace": "yes",
                       "partition-size:init_boot_a": "0x800000"}
        self.p.fastboot = Mock(side_effect=lambda op, *args, **kw:
            f"{args[0]}: {self.values[args[0]]}\nFinished. Total time: 0.001s"
            if op == "getvar" else "Sending OKAY\nWriting OKAY")

    def test_restore_sequence(self):
        self.p.flash("_a", root.STOCK)
        self.p.adb.assert_called_once_with("reboot", "fastboot")
        self.p.fastboot.assert_any_call("flash", "init_boot_a", str(root.STOCK), timeout=120)
        self.p.wait_boot.assert_called_once_with("_a")

    def test_bad_firmware_or_lock(self):
        for key in ["ro.build.fingerprint", "ro.boot.vbmeta.digest", "ro.boot.flash.locked", "ro.serialno"]:
            with patch.dict(self.props, {key: "wrong"}), self.assertRaises(RuntimeError):
                self.p.inspect()

    def test_no_write(self):
        for key in self.values:
            with patch.dict(self.values, {key: "wrong"}), self.assertRaises(RuntimeError):
                self.p.flash("_a", root.STOCK)
        self.assertFalse(any(c.args[0] == "flash" for c in self.p.fastboot.call_args_list))

    def test_selection(self):
        with patch.object(root, "run", return_value="ABC device model:X\nXYZ device model:Y"):
            with self.assertRaises(RuntimeError):
                root.select_device("adb", None)
            self.assertEqual(root.select_device("adb", "XYZ"), "XYZ")
        with patch.object(root, "run", return_value="adb-X._adb-tls-connect._tcp device model:X"):
            with self.assertRaises(RuntimeError):
                root.select_device("adb", None)

    def test_files(self):
        for path, checksum in root.HASHES.items():
            self.assertEqual(root.digest(path), checksum)
        self.assertIn(root.BUILD.encode(), root.STOCK.read_bytes())


if __name__ == "__main__":
    unittest.main()
