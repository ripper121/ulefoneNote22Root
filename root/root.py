"""Magisk installer for the unlocked Ulefone Note 22 EEA V14 only."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

HOME = Path(__file__).resolve().parent
APK = HOME / "Magisk.apk"
STOCK = HOME / "stock-init_boot_a.img"
BUILD = "Ulefone/GQ3295RW1_EEA/GQ3295RW1:16/BP2A.250605.031.A3/61008:user/release-keys"
VBMETA = "e4382514c65fbc289ff2d8290abd52a5b4a41c1442dcf9e9831298ab84e032d8"
HASHES = {
    APK: "89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7",
    STOCK: "540134540a8218665e135ebf79e427aa987a3f03313d8f7d15bcaacac97ea104",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tool(name):
    exe = name + (".exe" if os.name == "nt" else "")
    sdk = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Android/Sdk"
    for base in [os.getenv("ANDROID_HOME"), os.getenv("ANDROID_SDK_ROOT"), sdk]:
        if base:
            path = Path(base) / "platform-tools" / exe
            if path.is_file():
                return str(path)
    found = shutil.which(exe)
    require(found, f"Install Android SDK Platform-Tools. Missing {exe}")
    return found


def run(*args, timeout=120):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       encoding="utf-8", errors="replace", timeout=timeout)
    require(p.returncode == 0, f"{Path(args[0]).name} failed: {p.stdout.strip()}")
    return p.stdout.strip()


def select_device(adb, serial):
    listing = run(adb, "devices", "-l")
    print(listing)
    devices = [line.split()[0] for line in listing.splitlines()
               if re.match(r"^[A-Za-z0-9_-]+\s+device\s", line)]
    if not serial and len(devices) == 1:
        serial = devices[0]
    require(serial and serial in devices,
            "Connect by USB, authorize debugging and select the target with --serial SERIAL.")
    return serial


class Phone:
    def __init__(self, adb, fb, serial):
        self.adb_path, self.fb_path, self.serial = adb, fb, serial

    def adb(self, *args, timeout=120):
        return run(self.adb_path, "-s", self.serial, *args, timeout=timeout)

    def shell(self, command):
        return self.adb("shell", command)

    def fastboot(self, *args, timeout=30):
        return run(self.fb_path, "-s", self.serial, *args, timeout=timeout)

    def inspect(self):
        props = dict(re.findall(r"^\[([^]]+)\]: \[(.*?)\]$", self.shell("getprop"), re.M))
        print("Selected", self.serial, props.get("ro.product.model"), props.get("ro.build.fingerprint"))
        expected = {"ro.serialno": self.serial, "ro.product.device": "GQ3295RW1",
                    "ro.product.cpu.abi": "arm64-v8a", "ro.build.fingerprint": BUILD,
                    "ro.build.display.id": "GQ3295-RW1_EEA_V14",
                    "ro.boot.vbmeta.digest": VBMETA, "ro.boot.flash.locked": "0",
                    "ro.boot.vbmeta.device_state": "unlocked", "sys.boot_completed": "1"}
        for key, value in expected.items():
            require(props.get(key) == value, f"Unsupported {key}: {props.get(key)!r}, expected {value!r}")
        slot = props.get("ro.boot.slot_suffix")
        require(slot in ("_a", "_b"), "Cannot identify active slot")
        self.shell("test -b /dev/block/by-name/init_boot" + slot)
        battery = re.search(r"level:\s*(\d+)", self.shell("dumpsys battery"))
        require(battery and int(battery[1]) >= 40, "Charge the battery to at least 40%")
        print("Active partition: init_boot" + slot, "Battery:", battery[1] + "%")
        return slot

    def patch(self, folder):
        remote = "/data/local/tmp/note22_" + secrets.token_hex(8)
        out = folder / "magisk-init_boot.img"
        print("Installing Magisk and patching on", self.serial)
        require("Success" in self.adb("install", "-r", str(APK)), "Magisk installation failed")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "payload"
            src.mkdir()
            shutil.copyfile(STOCK, src / "stock.img")
            with ZipFile(APK) as z:
                for name in ("boot_patch.sh", "util_functions.sh"):
                    (src / name).write_bytes(z.read("assets/" + name))
                for name in ("busybox", "magiskboot", "magiskinit", "magisk", "init-ld"):
                    (src / name).write_bytes(z.read("lib/arm64-v8a/lib" + name + ".so"))
            self.shell("mkdir " + remote)
            try:
                self.adb("push", str(src), remote + "/")
                cd = "cd " + remote + "/payload && "
                log = self.shell(cd + "chmod 755 * && KEEPVERITY=true KEEPFORCEENCRYPT=true "
                                 "PATCHVBMETAFLAG=false ASH_STANDALONE=1 ./busybox sh boot_patch.sh stock.img")
                (folder / "patch.log").write_text(log, encoding="utf-8")
                require("Stock boot image detected" in log, "Unexpected input image")
                self.shell(cd + "./magiskboot unpack new-boot.img && "
                           "(./magiskboot cpio ramdisk.cpio test; test $? -eq 1)")
                checksum = self.shell(cd + "sha256sum new-boot.img").split()[0]
                self.adb("pull", remote + "/payload/new-boot.img", str(out))
                require(out.stat().st_size == STOCK.stat().st_size and digest(out) == checksum
                        and checksum != HASHES[STOCK] and out.read_bytes().startswith(b"ANDROID!"),
                        "Patched image verification failed")
            finally:
                self.shell("rm -rf " + remote)
        return out

    def flash(self, slot, image):
        part = "init_boot" + slot
        checksum = digest(image)
        print("Target:", self.serial, part, image, checksum)
        require(self.inspect() == slot, "Slot changed")
        print("Restarting into fastbootd. Keep USB connected.")
        self.adb("reboot", "fastboot")
        try:
            for key, expected in [("is-userspace", "yes"), ("unlocked", "yes"),
                                  ("current-slot", slot[1]), ("partition-size:" + part, "0x800000")]:
                result = self.fastboot("getvar", key, timeout=120)
                require(f"{key}: {expected}" in result.splitlines(), "Unexpected fastboot response: " + result)
            require(digest(image) == checksum, "Image changed before write")
        except Exception:
            print("No write attempted. Choose Reboot system now if still in fastbootd.")
            raise
        print("Writing", part, flush=True)
        try:
            result = self.fastboot("flash", part, str(image), timeout=120)
            print(result)
            require("Writing" in result and result.count("OKAY") >= 2 and "FAILED" not in result,
                    "Fastboot did not confirm the write")
        except Exception:
            print("Write uncertain. Stay in fastbootd and see README.md for recovery.")
            raise
        self.fastboot("reboot")
        self.wait_boot(slot)

    def wait_boot(self, slot):
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            try:
                done = self.adb("shell", "getprop sys.boot_completed", timeout=5)
            except (RuntimeError, subprocess.TimeoutExpired):
                done = ""
            if done == "1":
                require(self.inspect() == slot, "Phone booted on a different slot")
                return
            time.sleep(3)
        raise RuntimeError("Boot not confirmed. Check the phone and USB connection.")

    def status(self):
        result = self.shell("pidof magiskd; command -v su; su -v 2>/dev/null; true")
        print("Magisk status:", result or "No daemon or su detected")
        return "MAGISKSU" in result and bool(re.search(r"^\d+", result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="USB serial shown by adb devices")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--root", action="store_true", help="patch on device and flash active init_boot")
    mode.add_argument("--restore", action="store_true", help="restore stock active init_boot from Android")
    mode.add_argument("--verify", action="store_true", help="request a one-time root test")
    args = parser.parse_args()
    for path, expected in HASHES.items():
        require(digest(path) == expected, f"File checksum mismatch: {path}")
    adb = tool("adb")
    phone = Phone(adb, tool("fastboot"), select_device(adb, args.serial))
    slot = phone.inspect()
    installed = phone.status()
    if args.verify:
        print("Unlock the phone and grant Shell one-time access in Magisk.")
        result = phone.shell("su -c id")
        require("uid=0(" in result, "Root access not confirmed")
        print(result)
        return
    if not (args.root or args.restore):
        print("Read-only check passed. No changes made.")
        return
    if args.root:
        require(not installed and not phone.shell("pidof magiskd; command -v su; true"),
                "Root components already present. Check Magisk setup before proceeding.")
    action = "RESTORE" if args.restore else "ROOT"
    print("Back up your data first. A failed flash can prevent booting.")
    phrase = action + " " + phone.serial
    require(input(f"Type {phrase} to change init_boot{slot}: ").strip() == phrase, "Cancelled")
    if args.restore:
        image = STOCK
    else:
        folder = HOME / "runs" / phone.serial / time.strftime("%Y%m%d-%H%M%S")
        folder.mkdir(parents=True)
        image = phone.patch(folder)
    phone.flash(slot, image)
    if args.restore:
        print("Stock image written. Magisk app and app data may remain.")
        phone.status()
        return
    print("Unlock the phone. Accept additional setup in Magisk if prompted, then let it reboot.")
    phone.shell("am start -n com.topjohnwu.magisk/.ui.MainActivity")
    input("After setup and reboot, press Enter to check Magisk: ")
    phone.wait_boot(slot)
    require(phone.status(), "Magisk setup incomplete. Check the app before flashing again.")
    print("Magisk daemon and su detected. Run --verify to test Shell access.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, KeyboardInterrupt, EOFError) as error:
        sys.exit(f"Stopped: {error}")
