import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    from serial.tools import list_ports
except Exception:
    list_ports = None

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"
STOCK = ROOT / "stock"
LOGS = ROOT / "logs"
LOG_MD = ROOT / "unlock_log.md"
SPD_DUMP = TOOLS / "spd_dump.exe"
STAGE_SPL = TOOLS / "spl-stage-fdl2-bootb.bin"
UNLOCK_SPL = TOOLS / "spl-load-cboot-boot_b.bin"

TOOL_HASHES = {
    "custom_exec_no_verify_4ee8.bin": "a06838f71a2e938f4abb66cd80b1ef7992640db8d939d81c093fb60b83849cd9",
    "spl-load-cboot-boot_b.bin": "9d6a03c659e0ab8c933988607703b7d569860821e815bbcb235d3b9eae6881c5",
    "spl-stage-fdl2-bootb.bin": "b2e62d59235fd3d7758477335a7fe3ccf5557ba8d2ed2f5425760348dfd6b0af",
}

REQUIRED_TOOL_FILES = [
    "Channel.ini",
    "Channel9.dll",
    "spd_dump.exe",
    "custom_exec_no_verify_4ee8.bin",
    "spl-stage-fdl2-bootb.bin",
    "spl-load-cboot-boot_b.bin",
]

FLASH_ORDER = [
    "init_boot_a",
    "init_boot_b",
    "boot_a",
    "boot_b",
    "vendor_boot_a",
    "vendor_boot_b",
    "dtb_a",
    "dtb_b",
    "dtbo_a",
    "dtbo_b",
    "trustos_a",
    "trustos_b",
    "sml_a",
    "sml_b",
    "uboot_a",
    "uboot_b",
    "teecfg_a",
    "teecfg_b",
    "vbmeta_a",
    "vbmeta_b",
    "vbmeta_system_a",
    "vbmeta_system_b",
    "vbmeta_system_ext_a",
    "vbmeta_system_ext_b",
    "vbmeta_vendor_a",
    "vbmeta_vendor_b",
    "vbmeta_product_a",
    "vbmeta_product_b",
    "vbmeta_odm_a",
    "vbmeta_odm_b",
    "avbmeta_rs_a",
    "avbmeta_rs_b",
]


def find_program(name):
    candidates = []
    located = shutil.which(name)
    if located:
        candidates.append(Path(located))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Android" / "Sdk" / "platform-tools" / (name + ".exe"))
    candidates.append(Path.home() / "AppData" / "Local" / "Android" / "Sdk" / "platform-tools" / (name + ".exe"))
    candidates.append(Path(r"C:\platform-tools") / (name + ".exe"))
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


ADB = find_program("adb")
FASTBOOT = find_program("fastboot")


class RunLog:
    def __init__(self):
        LOGS.mkdir(parents=True, exist_ok=True)
        self.ts = time.strftime("%Y%m%d-%H%M%S")

    def start(self, label):
        if not LOG_MD.exists():
            LOG_MD.write_text("# Ulefone Note 22 Unlock Log\n", encoding="utf-8")
        with open(LOG_MD, "a", encoding="utf-8") as handle:
            handle.write(f"\n## Run {time.strftime('%Y-%m-%d %H:%M:%S')} - {label}\n\n")

    def line(self, message):
        stamp = time.strftime("%H:%M:%S")
        print(message, flush=True)
        with open(LOG_MD, "a", encoding="utf-8") as handle:
            handle.write(f"- [{stamp}] {message}\n")


def run_capture(cmd, timeout=30, cwd=None):
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        if not isinstance(out, bytes):
            out = str(out).encode("utf-8", errors="replace")
        return "timeout", out.decode("utf-8", errors="replace")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def confirm(prompt, default=False):
    suffix = "[Y/n]" if default else "[y/N]"
    while True:
        answer = input(f"{prompt} {suffix}: ").strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer y or n.")


def preflight(log):
    problems = []
    if list_ports is None:
        problems.append("pyserial is not installed (run: pip install pyserial)")
    if not ADB:
        problems.append("adb.exe not found (Android SDK platform-tools)")
    if not FASTBOOT:
        problems.append("fastboot.exe not found (Android SDK platform-tools)")
    for name in REQUIRED_TOOL_FILES:
        path = TOOLS / name
        if not path.exists():
            problems.append(f"missing {path}")
    for name, expected in TOOL_HASHES.items():
        path = TOOLS / name
        if not path.exists():
            problems.append(f"missing {path}")
        else:
            actual = sha256_file(path)
            if actual != expected:
                problems.append(f"hash mismatch for {path.name}: {actual}")
    manifest_path = STOCK / "manifest.json"
    if not manifest_path.exists():
        problems.append(f"missing {manifest_path}")
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for name in ["misc"] + FLASH_ORDER:
            path = STOCK / f"{name}.img"
            expected = manifest.get(name)
            if not expected:
                problems.append(f"manifest missing hash for {name}")
            elif not path.exists():
                problems.append(f"missing {path}")
            else:
                actual = sha256_file(path)
                if actual != expected:
                    problems.append(f"hash mismatch for {path.name}: {actual}")
    if problems:
        for problem in problems:
            log.line("PREFLIGHT FAIL: " + problem)
        raise RuntimeError("preflight failed")
    log.line("Preflight OK: tools, stock images and hashes verified")


def fastboot_devices():
    if not FASTBOOT:
        return []
    rc, out = run_capture([FASTBOOT, "devices", "-l"], timeout=20)
    devices = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "fastboot" and "?" not in parts[0]:
            devices.append(parts[0])
    return devices


def adb_devices():
    if not ADB:
        return []
    rc, out = run_capture([ADB, "devices"], timeout=20)
    devices = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("device", "recovery", "unauthorized"):
            devices.append((parts[0], parts[1]))
    return devices


def ensure_fastboot(preferred, log, action):
    while True:
        devices = fastboot_devices()
        if preferred and preferred in devices:
            log.line(f"Fastboot target connected: {preferred}")
            return preferred
        if len(devices) == 1:
            if preferred and devices[0] != preferred:
                log.line(f"Warning: Fastboot serial is {devices[0]}, expected {preferred}")
            log.line(f"Fastboot device connected: {devices[0]}")
            return devices[0]
        if len(devices) > 1:
            log.line("Multiple Fastboot devices: " + ", ".join(devices))
            choice = input("Enter target Fastboot serial: ").strip()
            if choice in devices:
                return choice
            print("Serial not in list.")
            continue
        print("\nBATTERY: IN. Keep the battery inserted and USB connected.")
        print(f"Prepare phone for {action}:")
        print("1) Hold Power about 15 s until the phone shuts down.")
        print("2) Hold Volume Down + Power and plug USB in; keep holding until 'Fastboot mode' appears.")
        print("3) Release both keys and leave USB connected.")
        input("Press Enter when Fastboot mode is visible on the phone: ")
        time.sleep(1.5)
        if not fastboot_devices():
            print("No Fastboot device detected.")
            if not confirm("Try again?", True):
                raise RuntimeError("Fastboot device not detected")


def fb_cmd(serial, args, log, label, timeout=180):
    cmd = [FASTBOOT, "-s", serial] + [str(item) for item in args]
    log.line("BATTERY: IN. Running: fastboot -s " + serial + " " + " ".join(str(item) for item in args))
    rc, out = run_capture(cmd, timeout=timeout)
    raw = LOGS / f"{log.ts}-{label}.txt"
    raw.write_text(out, encoding="utf-8", errors="ignore")
    for line in out.splitlines():
        stripped = line.strip()
        if stripped:
            log.line("  " + stripped)
    log.line(f"fastboot rc={rc}; raw log: {raw.name}")
    return rc, out


def check_unlock_by_flash(serial, log):
    rc, out = fb_cmd(
        serial,
        ["flash", "misc", str(STOCK / "misc.img")],
        log,
        "unlock-check-flash-misc",
        timeout=90,
    )
    if rc == 0:
        log.line("Fastboot write accepted: bootloader is UNLOCKED")
        return True
    lowered = out.lower()
    if "locked" in lowered:
        log.line("Fastboot write rejected: bootloader is LOCKED")
        return False
    raise RuntimeError("Unlock-check flash failed unexpectedly")


def bootrom_present():
    if list_ports is None:
        return False
    try:
        return any(port.vid == 0x1782 and port.pid == 0x4D00 for port in list_ports.comports())
    except Exception:
        return False


def enter_bootrom(log, reason):
    log.line(f"BATTERY: IN. Waiting for BootROM: {reason}")
    print("\nBATTERY: IN. Keep the battery inserted and USB connected.")
    print("Enter BootROM: unplug USB -> hold Power about 15 s until off -> release -> wait 3 s ->")
    print("hold Volume Down -> plug USB in -> keep holding about 3 s.")
    while True:
        input("Press Enter when the phone is in BootROM (black screen, SPRD U2S Diag / COM30 present): ")
        deadline = time.time() + 30
        while time.time() < deadline:
            if bootrom_present():
                log.line("BootROM SPRD3 port detected")
                return
            time.sleep(0.25)
        log.line("BootROM port not detected")
        print("SPRD U2S Diag (COM30) not found. Re-check Battery IN and the key sequence.")
        if not confirm("Try entering BootROM again?", True):
            raise RuntimeError("BootROM not detected")


def run_spd(payload, log, label, timeout=90):
    raw = LOGS / f"{log.ts}-{label}.txt"
    cmd = [str(SPD_DUMP), "--wait", "30", "--verbose", "1", "fdl", str(payload), "0x5000"]
    log.line(f"Uploading {payload.name} to BootROM at 0x5000")
    rc, out = run_capture(cmd, timeout=timeout, cwd=str(TOOLS))
    raw.write_text(out, encoding="utf-8", errors="ignore")
    for line in out.splitlines():
        stripped = line.strip()
        if any(key in stripped for key in ("Successfully connected", "CHECK_BAUD", "EXEC FDL1", "device removed", "usb_send failed")):
            log.line("  " + stripped)
    log.line(f"spd_dump rc={rc}; raw log: {raw.name}")
    return "EXEC FDL1" in out


def stage_fdl2(log):
    attempt = 0
    while True:
        attempt += 1
        enter_bootrom(log, "stage fdl2-cboot into boot_b")
        if run_spd(STAGE_SPL, log, f"stage-fdl2-{attempt}"):
            log.line("EXEC FDL1 seen; waiting 10 s for boot_b write")
            time.sleep(10)
            return
        log.line("Stage payload did not reach EXEC FDL1")
        if not confirm("Retry staging fdl2-cboot?", True):
            raise RuntimeError("Failed to stage fdl2-cboot")


def unlock_via_bootrom(log, max_attempts):
    stage_fdl2(log)
    for attempt in range(1, max_attempts + 1):
        if attempt > 1 and (attempt - 1) % 2 == 0:
            log.line("Re-staging fdl2-cboot before next unlock phase")
            stage_fdl2(log)
        enter_bootrom(log, f"unlock chainload attempt {attempt}")
        if not run_spd(UNLOCK_SPL, log, f"unlock-chainload-{attempt}"):
            log.line("Unlock chainload did not reach EXEC FDL1")
            if not confirm("Retry unlock attempt?", True):
                return False
            continue
        time.sleep(4)
        log.line("Unlock SPL chainload complete")
        if confirm("Does the phone screen show 'Flag is Unlocked' / 'INFO: LOCK FLAG IS : UNLOCK!!!' (even briefly)?"):
            log.line("Unlock marker screen confirmed by user")
            return True
        log.line(f"Unlock screen not confirmed (attempt {attempt} of {max_attempts})")
    return False


def flash_stock(serial, log):
    for name in FLASH_ORDER:
        rc, out = fb_cmd(
            serial,
            ["flash", name, str(STOCK / f"{name}.img")],
            log,
            f"flash-{name}",
            timeout=240,
        )
        if rc != 0:
            raise RuntimeError(f"fastboot flash {name} failed")
    for partition in ("userdata", "metadata", "cache"):
        rc, out = fb_cmd(serial, ["erase", partition], log, f"erase-{partition}", timeout=180)
        if rc != 0:
            raise RuntimeError(f"fastboot erase {partition} failed")


def wait_adb_online(serial, log, timeout=240):
    deadline = time.time() + timeout
    last_state = None
    while time.time() < deadline:
        state = None
        for device_serial, device_state in adb_devices():
            if device_serial == serial:
                state = device_state
                break
        if state == "device":
            log.line(f"ADB online: {serial} state=device")
            return True
        if state and state != last_state:
            log.line(f"ADB state for {serial}: {state}")
            if state == "unauthorized":
                print("If the phone shows 'Allow USB debugging', tap Allow.")
            last_state = state
        time.sleep(2)
    return False


def read_props(serial):
    if not ADB:
        return {}
    rc, out = run_capture([ADB, "-s", serial, "shell", "getprop"], timeout=30)
    props = {}
    for line in out.splitlines():
        match = re.match(r"\[(.*?)\]: \[(.*?)\]", line.strip())
        if match:
            props[match.group(1)] = match.group(2)
    return props


def verify_android(serial, log):
    if not wait_adb_online(serial, log, timeout=240):
        if confirm("ADB did not appear within 240 s. Does the phone screen show Android is booted?", False):
            log.line("User reports Android booted; unlock was confirmed by fastboot writes")
            return True
        raise RuntimeError("Android did not come online over ADB")
    deadline = time.time() + 90
    props = {}
    while time.time() < deadline:
        props = read_props(serial)
        if props.get("sys.boot_completed") == "1":
            break
        time.sleep(2)
    keys = [
        "sys.boot_completed",
        "ro.boot.flash.locked",
        "ro.boot.verifiedbootstate",
        "ro.boot.slot_suffix",
        "ro.product.model",
        "ro.build.display.id",
        "ro.serialno",
    ]
    values = {key: props.get(key, "") for key in keys}
    for key in keys:
        log.line(f"  {key}={values[key]}")
    if values["ro.boot.flash.locked"] != "0":
        raise RuntimeError("bootloader is not reported unlocked")
    if values["ro.boot.verifiedbootstate"] != "orange":
        raise RuntimeError("unexpected verified boot state: " + values["ro.boot.verifiedbootstate"])
    if values["sys.boot_completed"] != "1":
        raise RuntimeError("Android boot did not complete")
    log.line("SUCCESS: bootloader unlocked and Android booted")
    return True


def main():
    parser = argparse.ArgumentParser(description="Unlock and restore an Ulefone Note 22 (GQ3295RW1_EEA_V14).")
    parser.add_argument("--serial", default=None, help="Target phone serial (optional)")
    parser.add_argument("--yes", action="store_true", help="Skip typing UNLOCK confirmation")
    parser.add_argument("--max-unlock-attempts", type=int, default=6)
    parser.add_argument("--check", action="store_true", help="Verify bundled files and show connected devices, then exit")
    args = parser.parse_args()

    log = RunLog()
    log.start("preflight check" if args.check else "unlock and Android boot")
    try:
        preflight(log)
        if args.check:
            log.line("fastboot=" + str(FASTBOOT))
            log.line("adb=" + str(ADB))
            log.line("Fastboot devices: " + ", ".join(fastboot_devices()))
            adb_list = [f"{serial}({state})" for serial, state in adb_devices()]
            log.line("ADB devices: " + ", ".join(adb_list))
            return 0
        print("\nWARNING: This unlocks the bootloader, ERASES user data, and flashes stock boot-chain images.")
        print("Use only on your own Ulefone Note 22 (GQ3295RW1, build GQ3295-RW1_EEA_V14).")
        print("Keep the battery inserted and USB connected for every step.")
        if not args.yes:
            token = input("Type UNLOCK to continue: ").strip()
            if token != "UNLOCK":
                print("Aborted.")
                return 1
        log.line("BATTERY: IN. User confirmed unlock/wipe")
        serial = ensure_fastboot(args.serial, log, "unlock check")
        log.line(f"Target serial: {serial}")
        unlocked = check_unlock_by_flash(serial, log)
        if not unlocked:
            log.line("Bootloader is locked; starting BootROM SPL/cboot exploit chain")
            if not unlock_via_bootrom(log, args.max_unlock_attempts):
                raise RuntimeError("unlock screen was not confirmed after retries")
            serial = ensure_fastboot(serial, log, "post-unlock verification")
            if not check_unlock_by_flash(serial, log):
                raise RuntimeError("phone is still locked after unlock SPL chainload")
        else:
            log.line("Bootloader already unlocked; continuing with stock restore and boot")
        flash_stock(serial, log)
        rc, out = fb_cmd(serial, ["reboot"], log, "reboot", timeout=60)
        if rc != 0:
            raise RuntimeError("fastboot reboot failed")
        return 0 if verify_android(serial, log) else 1
    except KeyboardInterrupt:
        log.line("Aborted by user")
        print("Aborted by user.")
        return 130
    except Exception as exc:
        log.line(f"ERROR: {exc}")
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
