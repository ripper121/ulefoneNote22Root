#!/usr/bin/env python3
"""Unlock the bootloader and root a Ulefone Note 22 (GQ3295RW1) via ADB/fastboot.

Verified workflow for Ulefone Note 22 "GQ3295RW1_EEA" on GQ3295-RW1_EEA_V14:

  1. Model check  : verifies the connected ADB device is the correct model/firmware.
  2. Backup       : read-only AutoD downloader backup (GPT, critical partitions,
                    full eMMC image, splloader) into a timestamped backup folder.
                    This runs BEFORE any change; skip with --skip-backup.
  3. Bootloader   : NOT unlocked with `fastboot oem unlock` - this Ulefone rejects that
                    command (`FAILED (remote: 'Unlock bootloader fail.')`), just as it rejects
                    the identifier-token and CVE-2022-38694/FDL1 routes. The Note 22 bootloader
                    is unlocked with the custom SPL/cboot exploit chain loaded through
                    BootROM SPRD3: a hash-fixed patched SPL (DHTB SHA-256 recomputed) loads
                    `fdl2-cboot` staged in `boot_b`; its `set_lock_status(1)` calls the
                    TrustOS SMC op 0x31 and writes the unlock marker into `miscdata`@0x2000.
                    See ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md section 2.
                    On a LOCKED phone the script runs this unlock chain interactively: AutoD
                    stages `fdl2-cboot` in boot_b and erases splloader/splloader_bak, the custom
                    SPL and then the stock SPL are chainloaded from BootROM with `spd_dump` (the
                    script asks you to perform the USB/power key steps and confirm the on-screen
                    `INFO: LOCK FLAG IS : UNLOCK!!!`), then userdata/metadata are wiped and the
                    stock splloader/splloader_bak/boot_b are restored via AutoD (hash-verified).
                    Unlocking wipes all user data; afterwards complete the Android setup wizard,
                    re-enable USB debugging and re-run the script (with --skip-backup) to root.
  4. Root (Magisk): installs the Magisk app, reboots to userspace fastboot (fastbootd)
                    with `adb reboot fastboot` and flashes the Magisk-patched
                    `init_boot_<slot>`.
                    NOTE: the bootloader fastboot (and the AutoD downloader) run
                    U-Boot's `secure_avb_verify_image()` on init_boot and PANIC on a
                    modified image; userspace fastbootd does not, so we flash there.
  5. Verify       : checks magiskd is running as root after reboot.
  6. Boot chain   : after unlock/root, verifies that the eMMC boot chain was restored to stock
                    (spl_a/spl_b = mmcblk0boot0/1 first 256 KiB, boot_b = stock boot image).
                    A leftover modified/experimental SPL from a failed AutoD splloader restore
                    causes a ~73 s reboot loop (kernel freezes ~47 s after start). Repair with
                    --repair-boot-chain (writes restore\\splloader.bin + restore\\boot_b.img
                    from rooted Android and re-verifies the hashes).

Usage:
    python ulefone_note22_unlock_root.py --status
    python ulefone_note22_unlock_root.py --backup-only [--no-full-backup]
    python ulefone_note22_unlock_root.py --repair-boot-chain
    python ulefone_note22_unlock_root.py [--serial SERIAL] [--image PATH] [--apk PATH] [--yes]
"""
import argparse
import binascii
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

EXPECTED_PROPS = {
    "ro.product.manufacturer": "Ulefone",
    "ro.product.brand": "Ulefone",
    "ro.product.device": "GQ3295RW1",
    "ro.product.model": "Note 22",
    "ro.product.name": "GQ3295RW1_EEA",
    "ro.board.platform": "sp9863a",
    "ro.hardware": "s9863a1h10_go",
    "ro.build.display.id": "GQ3295-RW1_EEA_V14",
}

HERE = Path(__file__).resolve().parent
DEFAULT_TOOLS_DIR = (
    Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    / "Android" / "Sdk" / "platform-tools"
)
DEFAULT_IMAGE = HERE / "magisk_patched-31100_TLMS9.img"
DEFAULT_APK = HERE / "Magisk-v31.1.apk"
EXPECTED_IMAGE_SHA256 = "07a405705395c059ae7ef89fe165701b797f849366096d54d1a9b555d5c64b80"
# Stock post-unlock boot chain (from the pre-unlock V14 backup / restore\ folder).
EXPECTED_SPL_SHA256 = "735d2b7e691ac936c23223ed22fb33d0733b23170246f3032951f9d85373b34b"
EXPECTED_BOOT_B_SHA256 = "03fa529bda8595d164f27e9c0bc237480080240f8fa129dc1cb1e36580f969a8"
STOCK_SPL_IMAGE = HERE / "restore" / "splloader.bin"
STOCK_SPL_BAK_IMAGE = HERE / "restore" / "splloader_bak.bin"
STOCK_BOOT_B_IMAGE = HERE / "restore" / "boot_b.img"
# Unlock exploit artifacts (see ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md section 2).
CBOOT_STAGE_IMAGE = HERE / "exploit_dev" / "hash_test" / "fdl2-cboot-for-boot_b.bin"
CBOOT_STAGE_SHA256 = "10143d0188f1ff0601f6a7581f7a910da93be9acab84c03ba91276af7e4e6cf8"
UNLOCK_SPL_IMAGE = HERE / "exploit_dev" / "spl-load-cboot-boot_b.bin"
UNLOCK_SPL_SHA256 = "9d6a03c659e0ab8c933988607703b7d569860821e815bbcb235d3b9eae6881c5"
STOCK_CHAIN_SPL_IMAGE = HERE / "unlock_work" / "u-boot-spl-16k-sign.bin"
STOCK_CHAIN_SPL_SHA256 = "46d58801ec98ec5c1ef7c856510686421006ded07a9abf172300da929b026a5e"
SPD_DUMP_TOOL = HERE / "cve" / "itel_vision_3" / "spd_dump.exe"
# spd_dump loads this helper from its working directory for the BootROM (SPRD3) exploit;
# without it the FDL1 stage is skipped and the upload fails with CHECK_BAUD FAIL.
CUSTOM_EXEC_FILE = SPD_DUMP_TOOL.parent / "custom_exec_no_verify_4ee8.bin"
CUSTOM_EXEC_SHA256 = "a06838f71a2e938f4abb66cd80b1ef7992640db8d939d81c093fb60b83849cd9"


class ScriptError(RuntimeError):
    pass


def find_tool(name, override=None):
    if override:
        p = Path(override)
        if not p.exists():
            raise ScriptError(f"{name} not found: {p}")
        return str(p)
    found = shutil.which(name)
    if found:
        return found
    candidate = DEFAULT_TOOLS_DIR / (name + ".exe")
    if candidate.exists():
        return str(candidate)
    candidate = DEFAULT_TOOLS_DIR / name
    if candidate.exists():
        return str(candidate)
    raise ScriptError(
        f"{name} not found in PATH or {DEFAULT_TOOLS_DIR}; pass --{name} PATH"
    )


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"TIMEOUT after {timeout}s: {' '.join(cmd)}"
    except OSError as exc:
        return 126, f"OSError: {exc}"


def adb_getprop(adb, serial, prop):
    rc, out = run([adb, "-s", serial, "shell", "getprop", prop], timeout=20)
    return out.strip() if rc == 0 else ""


def adb_devices(adb):
    rc, out = run([adb, "devices"], timeout=20)
    entries = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            entries.append((parts[0], parts[1]))
    return entries


def fastboot_devices(fastboot):
    rc, out = run([fastboot, "devices"], timeout=15)
    serials = []
    if rc != 0 and rc != 124:
        return serials
    for line in out.splitlines():
        parts = line.strip().split()
        if parts and not parts[0].startswith("<") and "fastboot" in line.lower():
            serials.append(parts[0])
    return serials


def collect_props(adb, serial):
    props = {}
    for key in EXPECTED_PROPS:
        props[key] = adb_getprop(adb, serial, key)
    props["ro.boot.flash.locked"] = adb_getprop(adb, serial, "ro.boot.flash.locked")
    props["ro.boot.verifiedbootstate"] = adb_getprop(adb, serial, "ro.boot.verifiedbootstate")
    props["ro.boot.slot_suffix"] = adb_getprop(adb, serial, "ro.boot.slot_suffix")
    props["ro.build.version.release"] = adb_getprop(adb, serial, "ro.build.version.release")
    return props


def is_target(props):
    return (
        props.get("ro.product.device") == EXPECTED_PROPS["ro.product.device"]
        and props.get("ro.product.model") == EXPECTED_PROPS["ro.product.model"]
    )


def print_model_report(props, force=False):
    print("Model check:")
    ok = True
    for key, expected in EXPECTED_PROPS.items():
        actual = props.get(key, "")
        match = actual == expected
        if key == "ro.build.display.id" and not match and force:
            print(f"  [WARN] {key}: {actual!r} (expected {expected!r}) -- forced")
            continue
        ok = ok and match
        print(f"  [{'OK' if match else 'FAIL'}] {key}: {actual!r} (expected {expected!r})")
    print(f"  slot: {props.get('ro.boot.slot_suffix')}  "
          f"verifiedbootstate: {props.get('ro.boot.verifiedbootstate')}  "
          f"flash.locked: {props.get('ro.boot.flash.locked')}  "
          f"android: {props.get('ro.build.version.release')}")
    return ok


def select_note22(adb, serial_arg=None):
    entries = adb_devices(adb)
    if serial_arg:
        state = next((st for s, st in entries if s == serial_arg), None)
        if state is None:
            raise ScriptError(f"device {serial_arg} not found in 'adb devices'")
        if state != "device":
            raise ScriptError(f"device {serial_arg} is in state {state!r} (authorize USB debugging on the phone)")
        return serial_arg
    if not entries:
        raise ScriptError(
            "no ADB devices found. Connect the phone, enable USB debugging and accept the prompt."
        )
    unauthorized = [s for s, st in entries if st == "unauthorized"]
    candidates = [
        s for s, st in entries
        if st == "device" and "." not in s and ":" not in s and "_adb-tls" not in s
    ]
    matches = []
    for serial in candidates:
        try:
            props = collect_props(adb, serial)
        except Exception:
            continue
        if is_target(props):
            matches.append(serial)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ScriptError(f"multiple Note 22 devices connected: {matches} -- pass --serial")
    detail = ", ".join(f"{s}({st})" for s, st in entries)
    extra = f" Unauthorized device(s): {unauthorized} (accept the USB debugging prompt)." if unauthorized else ""
    raise ScriptError(f"no connected device matches Ulefone Note 22 (GQ3295RW1). Found: {detail}.{extra}")


def wait_for_adb(adb, serial, timeout=300, paused_setup=False):
    deadline = time.monotonic() + timeout
    reminded = False
    while time.monotonic() < deadline:
        entries = dict(adb_devices(adb))
        state = entries.get(serial)
        if state == "device":
            return True
        if state == "unauthorized" and not reminded:
            print("  Phone is 'unauthorized' - accept the 'Allow USB debugging' prompt on the phone.")
            reminded = True
        time.sleep(2)
    return False


def wait_for_adb_or_pause(adb, serial, timeout=900):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        entries = dict(adb_devices(adb))
        state = entries.get(serial)
        if state == "device":
            return True
        time.sleep(2)
    return False


def wait_for_fastboot(fastboot, serial, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if serial in fastboot_devices(fastboot):
            return True
        time.sleep(1.5)
    return False


def _file_sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _require_artifact(path, expected_sha, label):
    if not path.exists():
        raise ScriptError(f"{label} not found: {path}")
    actual = _file_sha256(path)
    if expected_sha and actual != expected_sha:
        raise ScriptError(
            f"{label} sha256 mismatch ({actual[:16]}..., expected {expected_sha[:16]}...): {path}"
        )
    return path


def _isatty():
    try:
        return sys.stdin.isatty()
    except Exception:
        return False


def _prompt_pause(message):
    if not _isatty():
        raise ScriptError(
            "an interactive terminal is required for this physical step: " + message
        )
    try:
        input("\n" + message + "\nPress Enter when ready... ")
    except EOFError:
        raise ScriptError("input closed while waiting for the physical step")


def _prompt_yes_no(question):
    if not _isatty():
        return False
    try:
        answer = input(question + " [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def wait_for_autod_port(timeout=60):
    from serial.tools import list_ports
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        targets = [p for p in list_ports.comports() if p.vid == 0x1782 and p.pid == 0x4D00]
        if len(targets) == 1:
            return targets[0].device
        if len(targets) > 1:
            raise ScriptError("more than one AutoD download port (1782:4D00) found")
        time.sleep(0.5)
    raise ScriptError("AutoD download device (VID 1782:4D00) did not appear")


def autod_read_bytes(link, name, size, offset=0, step=0xF000):
    if len(name) >= 36 or size <= 0 or offset < 0 or offset + size >= 2**32:
        raise ScriptError("invalid bounded AutoD read request")
    select = name.encode("utf-16le").ljust(72, b"\0") + struct.pack("<I", offset + size)
    autod_expect(link, 0x10, select)
    content = bytearray()
    try:
        while len(content) < size:
            length = min(step, size - len(content))
            where = offset + len(content)
            chunk = autod_expect(link, 0x11, struct.pack("<II", length, where), wanted=0x93, timeout=30)
            if len(chunk) != length:
                raise ScriptError(f"short AutoD read at {where:#x}: {len(chunk)}/{length}")
            content.extend(chunk)
    finally:
        autod_expect(link, 0x12)
    return bytes(content)


def autod_write_jobs(adb, serial, jobs, reset=True, start_autod=True):
    """Write (partition, file) jobs via AutoD with readback verification; reset when done."""
    try:
        import serial as pyserial
    except ImportError:
        raise ScriptError("pyserial is required for AutoD writes (pip install pyserial)")
    if start_autod:
        print("Rebooting to U-Boot AutoD downloader (adb reboot autodloader)...")
        run([adb, "-s", serial, "reboot", "autodloader"], timeout=30)
    port_name = wait_for_autod_port(60)
    print(f"Connected: {port_name}")
    with pyserial.Serial(port_name, 115200, timeout=0.1, write_timeout=5,
                         dsrdtr=False, rtscts=False) as port:
        port.dtr = False
        port.rts = False
        link = AutoDLink(port)
        ready = False
        try:
            version = link.handshake()
            if not version.startswith(b"SPRD4:AutoD"):
                raise ScriptError(f"unexpected download mode version: {version!r}")
            autod_expect(link, 0x00)
            autod_expect(link, 0x04, timeout=15)
            if not link.handshake().startswith(b"SPRD4:AutoD"):
                raise ScriptError("unexpected second-stage download mode")
            autod_expect(link, 0x00)
            reply, info = link.command(0x04, timeout=15)
            if reply not in (0x80, 0x96):
                raise ScriptError(f"AutoD stage transition failed: {reply:#x}")
            flags = {}
            if info.startswith(b"newt"):
                off = 4
                while off + 4 <= len(info):
                    tag, size = struct.unpack_from("<HH", info, off)
                    off += 4
                    if off + size > len(info):
                        break
                    flags[tag] = int.from_bytes(info[off:off + size], "little")
                    off += size
            if flags.get(0):
                autod_expect(link, 0x21)
                link.transcode = False
            ready = True
            for name, path in jobs:
                data = path.read_bytes()
                print(f"  writing {name}: {len(data)} bytes from {path.name} "
                      f"(sha256 {hashlib.sha256(data).hexdigest()[:16]}...)", flush=True)
                select = name.encode("utf-16le").ljust(72, b"\0") + struct.pack("<I", len(data))
                autod_expect(link, 0x01, select, timeout=30)
                chunks = (len(data) + 4095) // 4096
                for idx, off in enumerate(range(0, len(data), 4096)):
                    autod_expect(link, 0x02, data[off:off + 4096], timeout=30)
                    if chunks >= 4096 and idx and idx % 4096 == 0:
                        print(f"    {name}: {idx}/{chunks} chunks", flush=True)
                autod_expect(link, 0x03, timeout=30)
                print(f"  verifying {name} readback...", flush=True)
                after = autod_read_bytes(link, name, len(data))
                if after != data:
                    raise ScriptError(f"readback mismatch for {name}: write was not committed")
                print(f"  PASS: {name} written and verified")
        finally:
            if ready and reset:
                try:
                    link.command(0x05, timeout=5)
                    print("  device reset sent")
                except Exception as exc:
                    print(f"  reset send failed: {type(exc).__name__}: {exc}")


def run_spd_dump(payload_path, wait_s, log_path, timeout=180, settle_s=8):
    """Chainload a payload from BootROM SPRD3 with spd_dump and log its output.

    spd_dump must run with its working directory containing custom_exec_no_verify_4ee8.bin
    (same folder as spd_dump.exe here), otherwise the SPRD3 BootROM exploit is skipped.
    """
    if not SPD_DUMP_TOOL.exists():
        raise ScriptError(f"spd_dump.exe not found: {SPD_DUMP_TOOL}")
    _require_artifact(CUSTOM_EXEC_FILE, CUSTOM_EXEC_SHA256,
                      r"cve\itel_vision_3\custom_exec_no_verify_4ee8.bin")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [str(SPD_DUMP_TOOL), "--wait", str(wait_s), "--verbose", "1", "fdl", str(payload_path), "0x5000"]
    print(f"  running: spd_dump --wait {wait_s} --verbose 1 fdl {payload_path.name} 0x5000")
    print("  (do not unplug the USB cable while the payload is being uploaded)")
    exec_seen = None
    with open(log_path, "wb") as logf:
        proc = subprocess.Popen(cmd, cwd=str(SPD_DUMP_TOOL.parent), stdin=subprocess.DEVNULL,
                                stdout=logf, stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        try:
            while time.monotonic() - t0 < timeout:
                if proc.poll() is not None:
                    break
                if exec_seen is None:
                    try:
                        if b"EXEC FDL1" in log_path.read_bytes():
                            exec_seen = time.monotonic()
                            print("  EXEC FDL1 seen - payload is running", flush=True)
                    except OSError:
                        pass
                else:
                    if time.monotonic() - exec_seen >= settle_s:
                        break
                time.sleep(0.25)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
    text = log_path.read_text(errors="replace")
    print(f"  spd_dump log: {log_path}")
    if "EXEC FDL1" not in text:
        tail = "\n".join("    " + line for line in text.splitlines()[-8:])
        raise ScriptError(
            f"spd_dump did not report 'EXEC FDL1' - chainload failed. Log: {log_path}\n{tail}"
        )
    return text


def adb_state(adb, serial):
    """Exact adb state for the serial (device, recovery, unauthorized, ...) or None."""
    return dict(adb_devices(adb)).get(serial)


def wait_for_mode(adb, fastboot, serial, timeout=180):
    """Wait until the phone shows up; returns 'fastboot', 'adb', 'recovery', 'autod' or None."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if serial in fastboot_devices(fastboot):
            return "fastboot"
        state = adb_state(adb, serial)
        if state == "device":
            return "adb"
        if state in ("recovery", "sideload"):
            return "recovery"
        try:
            from serial.tools import list_ports
            if any(p.vid == 0x1782 and p.pid == 0x4D00 for p in list_ports.comports()):
                return "autod"
        except Exception:
            pass
        time.sleep(1)
    return None


def wait_for_adb_authorized_prompt(adb, serial, timeout=900):
    """Wait for Android ADB in 'device' state, printing setup/USB-debugging reminders."""
    deadline = time.monotonic() + timeout
    last_note = 0.0
    while time.monotonic() < deadline:
        state = adb_state(adb, serial)
        if state == "device":
            return True
        now = time.monotonic()
        if now - last_note >= 25:
            last_note = now
            if state == "unauthorized":
                print("  [waiting] ADB is unauthorized: accept 'Allow USB debugging' on the phone "
                      "(complete the setup wizard first, then enable Developer options -> USB debugging).",
                      flush=True)
            elif state in ("recovery", "sideload"):
                print(f"  [waiting] phone is in {state} mode; it needs to boot fresh Android first.", flush=True)
            else:
                print(f"  [waiting] adb state={state!r}; waiting for Android with USB debugging authorized...",
                      flush=True)
        time.sleep(2)
    return False


def wipe_userdata_fastboot(fastboot, serial):
    print("Wiping userdata + metadata via fastboot (the unlock invalidated the old encryption keys)...")
    for part in ("userdata", "metadata"):
        rc, out = run([fastboot, "-s", serial, "erase", part], timeout=240)
        last = out.strip().splitlines()[-1] if out.strip() else ""
        print(f"  fastboot erase {part}: rc={rc} {last}")
        if rc != 0 or "FAILED" in (out or "").upper():
            raise ScriptError(f"fastboot erase {part} failed: {out.strip()}")


def restore_stock_boot_chain_via_autod(adb, serial, already_autod=False, attempts=3):
    for path, sha, label in (
        (STOCK_SPL_IMAGE, EXPECTED_SPL_SHA256, r"restore\splloader.bin"),
        (STOCK_SPL_BAK_IMAGE, EXPECTED_SPL_SHA256, r"restore\splloader_bak.bin"),
        (STOCK_BOOT_B_IMAGE, EXPECTED_BOOT_B_SHA256, r"restore\boot_b.img"),
    ):
        _require_artifact(path, sha, label)
    last_exc = None
    for attempt in range(1, attempts + 1):
        try:
            print(f"Restoring stock splloader, splloader_bak and boot_b via AutoD "
                  f"(attempt {attempt}/{attempts})...")
            autod_write_jobs(
                adb, serial,
                [("splloader", STOCK_SPL_IMAGE),
                 ("splloader_bak", STOCK_SPL_BAK_IMAGE),
                 ("boot_b", STOCK_BOOT_B_IMAGE)],
                reset=True, start_autod=not (already_autod and attempt == 1),
            )
            return
        except Exception as exc:
            last_exc = exc
            print(f"  restore attempt {attempt} failed: {exc}")
            if attempt < attempts:
                _prompt_pause(
                    "AutoD restore failed. If the phone is not in Android, power-cycle it until Android "
                    "boots (or follow the manual recovery), then retry the restore."
                )
                wait_for_adb(adb, serial, timeout=240)
    raise ScriptError(f"could not restore the stock boot chain via AutoD: {last_exc}")


def wipe_userdata_via_fastboot(adb, fastboot, serial):
    """With the stock SPL in eMMC, enter fastboot from Android (or via keys) and wipe user data."""
    if wait_for_adb(adb, serial, timeout=180):
        print("Rebooting to fastboot to wipe userdata/metadata...")
        run([adb, "-s", serial, "reboot", "bootloader"], timeout=30)
        if wait_for_fastboot(fastboot, serial, timeout=90):
            wipe_userdata_fastboot(fastboot, serial)
            print("Rebooting from fastboot...")
            run([fastboot, "-s", serial, "reboot"], timeout=30)
            return
        print("  fastboot did not appear automatically.")
    else:
        print("  Phone did not come up on Android ADB.")
    print("  Hold Volume Down + Power (plug USB if needed) until the fastboot screen appears.")
    _prompt_pause("Press Enter when the fastboot screen is visible.")
    if not wait_for_fastboot(fastboot, serial, timeout=90):
        raise ScriptError("fastboot device did not appear for the userdata wipe")
    wipe_userdata_fastboot(fastboot, serial)
    print("Rebooting from fastboot...")
    run([fastboot, "-s", serial, "reboot"], timeout=30)


def unlock_bootloader(adb, fastboot, serial, assume_yes):
    """Bootloader unlock via the custom SPL/cboot exploit chain (see manual section 2)."""
    print("\n=== Bootloader unlock (custom SPL/cboot exploit chain) ===")
    print("This procedure ERASES ALL USER DATA and will:")
    print("  1. AutoD: stage fdl2-cboot in boot_b and erase splloader + splloader_bak -> BootROM SPRD3")
    print("  2. BootROM chainload of the custom unlock SPL (writes the unlock marker to miscdata@0x2000)")
    print("  3. BootROM chainload of the stock SPL so the phone can boot again")
    print("  4. wipe userdata/metadata and restore stock splloader, splloader_bak, boot_b via AutoD")
    print("You will be asked to perform USB/power-button steps at the right moments.")
    if not assume_yes:
        if not _isatty():
            raise ScriptError(
                "refusing to unlock without an interactive terminal (pass --yes to skip only this confirmation)"
            )
        answer = input("Type UNLOCK to proceed (anything else aborts): ").strip()
        if answer != "UNLOCK":
            raise ScriptError("unlock cancelled by user")

    for path, sha, label in (
        (CBOOT_STAGE_IMAGE, CBOOT_STAGE_SHA256, r"exploit_dev\hash_test\fdl2-cboot-for-boot_b.bin"),
        (UNLOCK_SPL_IMAGE, UNLOCK_SPL_SHA256, r"exploit_dev\spl-load-cboot-boot_b.bin"),
        (STOCK_CHAIN_SPL_IMAGE, STOCK_CHAIN_SPL_SHA256, r"unlock_work\u-boot-spl-16k-sign.bin"),
        (STOCK_SPL_IMAGE, EXPECTED_SPL_SHA256, r"restore\splloader.bin"),
        (STOCK_SPL_BAK_IMAGE, EXPECTED_SPL_SHA256, r"restore\splloader_bak.bin"),
        (STOCK_BOOT_B_IMAGE, EXPECTED_BOOT_B_SHA256, r"restore\boot_b.img"),
        (CUSTOM_EXEC_FILE, CUSTOM_EXEC_SHA256, r"cve\itel_vision_3\custom_exec_no_verify_4ee8.bin"),
    ):
        _require_artifact(path, sha, label)
    if not SPD_DUMP_TOOL.exists():
        raise ScriptError(f"spd_dump.exe not found: {SPD_DUMP_TOOL}")

    log_dir = Path.cwd() / ("ulefone-note22-unlock-logs-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    log_dir.mkdir(parents=True, exist_ok=True)
    print(f"Logs: {log_dir}")
    zero_file = log_dir / "zeros-256k.bin"
    zero_file.write_bytes(bytes(256 * 1024))

    def bootrom_prompt():
        print("Put the phone into BootROM SPRD3 (black screen, USB device 1782:4D00):")
        print("  1. unplug the USB cable")
        print("  2. hold Power for ~15 s, release")
        print("  3. wait ~3 s")
        print("  4. hold Volume Down only, plug the USB cable back in, keep holding ~3 s")

    def chainload_stock(tag):
        bootrom_prompt()
        _prompt_pause(
            f"Power-cycle into BootROM SPRD3 as described, then press Enter for the stock SPL chainload ({tag})."
        )
        run_spd_dump(STOCK_CHAIN_SPL_IMAGE, wait_s=30, log_path=log_dir / f"stock-spl-chainload-{tag}.log")
        print("Waiting for the phone to re-enumerate (fastboot / Recovery / ADB / AutoD)...")
        found = wait_for_mode(adb, fastboot, serial, timeout=180)
        print(f"Detected mode: {found or 'none'}")
        return found

    def recovery_wipe_instructions():
        print("The unlock invalidated the old userdata encryption keys (Recovery reports")
        print("init_user0_failed / 'Need to Wipe userdata'), so Android cannot boot until userdata is wiped.")
        print("On this build holding Volume Down at boot enters Android Recovery (not fastboot):")
        print("  1. unplug USB, hold Power ~15 s, release")
        print("  2. hold Volume Down while pressing Power briefly; keep Volume Down held until Recovery appears")
        print("  3. in the Recovery menu (Volume keys move, Power selects): Wipe data/factory reset -> confirm")
        print("  4. the eMMC SPL is still erased, so the phone lands in BootROM SPRD3 on the next reset;")
        print("     the script will chainload the stock SPL again so fresh Android boots.")

    # Step 1 - one AutoD session: stage fdl2-cboot in boot_b, then erase both SPL copies
    print("\n--- Step 1/4: AutoD: stage fdl2-cboot in boot_b + erase splloader/splloader_bak ---")
    autod_write_jobs(
        adb, serial,
        [("boot_b", CBOOT_STAGE_IMAGE),
         ("splloader", zero_file),
         ("splloader_bak", zero_file)],
        reset=True,
    )
    print("The eMMC SPL is now erased: the phone shows a black screen and enumerates in BootROM SPRD3.")

    # Step 2 - chainload the custom unlock SPL
    print("\n--- Step 2/4: chainload the custom unlock SPL from BootROM SPRD3 ---")
    for attempt in (1, 2, 3):
        bootrom_prompt()
        _prompt_pause("Ready to run the unlock chainload?")
        run_spd_dump(UNLOCK_SPL_IMAGE, wait_s=10, log_path=log_dir / f"unlock-chainload-{attempt}.log")
        if _prompt_yes_no("Does the phone screen show 'INFO: LOCK FLAG IS : UNLOCK!!!'?"):
            break
        print("  [warn] Unlock message not confirmed; put the phone back into BootROM and retry.")
    else:
        raise ScriptError(
            "unlock marker not confirmed after 3 attempts; the eMMC SPL is erased (phone stays in BootROM). "
            "Re-run the script or follow manual section 2 from step 3."
        )

    # Step 3 - chainload the stock SPL
    print("\n--- Step 3/4: chainload the stock SPL so the phone can boot again ---")
    mode = chainload_stock("1")

    # Step 4 - wipe userdata and restore the stock boot chain
    print("\n--- Step 4/4: wipe userdata + restore stock splloader/splloader_bak/boot_b ---")
    if mode in ("adb", "autod"):
        # Android is reachable (or AutoD already): restore the stock boot chain first.
        restore_stock_boot_chain_via_autod(adb, serial, already_autod=(mode == "autod"))
        print("Stock boot chain restored via AutoD. Waiting for Android...")
        wait_for_adb(adb, serial, timeout=300)
        if boot_chain_hashes(adb, serial) is not None:
            check_boot_chain(adb, serial)
        wipe_userdata_via_fastboot(adb, fastboot, serial)
    else:
        if mode == "fastboot":
            print("The phone is in fastboot (stock SPL chainloaded in RAM; the eMMC SPL is still erased).")
            wipe_userdata_fastboot(fastboot, serial)
            print("Wipe done. Rebooting: the eMMC SPL is still erased, so the phone lands in BootROM SPRD3.")
            run([fastboot, "-s", serial, "reboot"], timeout=30)
            time.sleep(5)
        else:  # recovery or none
            if mode == "recovery":
                print("Android Recovery is up (ADB shows the 'recovery' state).")
            else:
                print("The phone did not appear on ADB/fastboot after the stock SPL chainload.")
            recovery_wipe_instructions()
            _prompt_pause(
                "Complete the wipe in Recovery, then power the phone off so it can be put into "
                "BootROM SPRD3 for the stock SPL chainload."
            )
        # Chainload the stock SPL again so fresh Android boots from RAM
        mode2 = chainload_stock("2")
        if mode2 not in ("adb", "autod"):
            raise ScriptError(
                f"phone did not boot fresh Android after the second stock SPL chainload (mode={mode2!r}). "
                "If Recovery is shown, complete 'Wipe data/factory reset' and re-run the script; "
                "if it is in BootROM, re-run the script and follow the prompts."
            )
        if mode2 == "autod":
            restore_stock_boot_chain_via_autod(adb, serial, already_autod=True)
            wait_for_adb(adb, serial, timeout=300)
        else:
            print("Fresh Android is booting (userdata wiped).")
            print("On the phone: complete the setup wizard, enable Developer options -> USB debugging,")
            print("and accept the 'Allow USB debugging' prompt for this PC.")
            print("Do NOT reboot the phone until this script finishes restoring the eMMC SPL.")
            if not wait_for_adb_authorized_prompt(adb, serial, timeout=900):
                raise ScriptError(
                    "phone did not come up on authorized ADB. The eMMC SPL/boot_b are still not restored: "
                    "keep the phone powered, complete the setup wizard, enable USB debugging, accept the prompt, "
                    "then run: python ulefone_note22_unlock_root.py --skip-backup   (the script checks the boot chain)"
                )
            restore_stock_boot_chain_via_autod(adb, serial)
            print("Stock boot chain restored via AutoD. Waiting for Android...")
            wait_for_adb(adb, serial, timeout=300)

    if adb_state(adb, serial) == "device":
        locked = adb_getprop(adb, serial, "ro.boot.flash.locked")
        vb = adb_getprop(adb, serial, "ro.boot.verifiedbootstate")
        print(f"Boot state: ro.boot.flash.locked={locked!r} ro.boot.verifiedbootstate={vb!r}")
    print("Unlock finished: userdata is wiped and the phone boots with the stock eMMC boot chain.")
    print("Complete the Android setup wizard, enable Developer options -> USB debugging and accept")
    print("the USB debugging prompt, then run:")
    print("  python ulefone_note22_unlock_root.py --skip-backup    (root with Magisk via fastbootd)")


def is_magisk_running(adb, serial):
    rc, out = run([adb, "-s", serial, "shell", "ps", "-A"], timeout=20)
    return rc == 0 and ("magiskd" in out)


SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def adb_shell_su(adb, serial, cmd, timeout=120):
    """Run a shell command as root via `adb shell su -c '<cmd>'` (quoting preserved)."""
    quoted = "'" + cmd.replace("'", "'\"'\"'") + "'"
    return run([adb, "-s", serial, "shell", f"su -c {quoted}"], timeout=timeout)


def adb_su_read_sha256(adb, serial, device_path, dd_args):
    """sha256 of a device block-device region via adb shell root, or None when su is unavailable."""
    cmd = f"dd if={device_path} {dd_args} 2>/dev/null | sha256sum"
    rc, out = adb_shell_su(adb, serial, cmd, timeout=90)
    if rc != 0:
        return None
    m = re.search(r"\b([0-9a-fA-F]{64})\b", out or "")
    if not m:
        return None
    digest = m.group(1).lower()
    # `su` missing/permission denied can pipe empty output into sha256sum (hash of empty input)
    return None if digest == SHA256_EMPTY else digest


def boot_chain_hashes(adb, serial):
    """Return {spl_a, spl_b, boot_b} sha256 values, or None if adb shell root is unavailable."""
    spl_a = adb_su_read_sha256(adb, serial, "/dev/block/mmcblk0boot0", "bs=262144 count=1")
    if spl_a is None:
        return None
    spl_b = adb_su_read_sha256(adb, serial, "/dev/block/mmcblk0boot1", "bs=262144 count=1")
    boot_b = adb_su_read_sha256(adb, serial, "/dev/block/by-name/boot_b", "bs=1048576")
    return {"spl_a": spl_a, "spl_b": spl_b, "boot_b": boot_b}


def check_boot_chain(adb, serial, quiet_if_unavailable=False):
    """Verify the eMMC boot chain is stock. Returns True (OK), False (mismatch) or None (unknown)."""
    hashes = boot_chain_hashes(adb, serial)
    if hashes is None:
        if not quiet_if_unavailable:
            print("Boot-chain check: SKIPPED (adb shell root/su not available).")
            print("  Enable Magisk -> Settings -> Superuser access -> 'Apps and ADB' and re-run,")
            print("  or verify spl_a/spl_b/boot_b hashes as in the manual section 2 step 6.")
        return None
    ok = True
    for label, actual, expected in (("spl_a", hashes.get("spl_a"), EXPECTED_SPL_SHA256),
                                    ("spl_b", hashes.get("spl_b"), EXPECTED_SPL_SHA256),
                                    ("boot_b", hashes.get("boot_b"), EXPECTED_BOOT_B_SHA256)):
        if actual == expected:
            print(f"Boot chain {label}: OK (stock, sha256 {expected[:16]}...)")
        else:
            ok = False
            print(f"Boot chain {label}: MISMATCH (got {str(actual)[:16]}..., expected {expected[:16]}...)")
    if not ok:
        print("  [warn] eMMC boot chain is NOT stock. A leftover modified/experimental SPL in spl_a/spl_b")
        print("         causes a ~73 s reboot loop (kernel freezes ~47 s after kernel start), and boot_b")
        print("         may still hold the staged DHTB exploit payload. Repair with:")
        print("           python ulefone_note22_unlock_root.py --repair-boot-chain")
    return ok


def repair_boot_chain(adb, serial):
    """Write stock splloader.bin to spl_a/spl_b and stock boot_b.img from rooted Android."""
    print("\n=== Repair eMMC boot chain (restore stock SPL + boot_b) ===")
    for path, expected, label in (
        (STOCK_SPL_IMAGE, EXPECTED_SPL_SHA256, r"restore\splloader.bin"),
        (STOCK_BOOT_B_IMAGE, EXPECTED_BOOT_B_SHA256, r"restore\boot_b.img"),
    ):
        if not path.exists():
            raise ScriptError(f"stock image not found: {path}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise ScriptError(
                f"{label} sha256 mismatch ({actual[:16]}..., expected {expected[:16]}...); refusing to write"
            )
    if boot_chain_hashes(adb, serial) is None:
        raise ScriptError(
            "adb shell root (su) is required for the boot-chain repair; enable "
            "Magisk -> Settings -> Superuser access -> 'Apps and ADB' first"
        )
    rc, out = run([adb, "-s", serial, "push", str(STOCK_SPL_IMAGE), "/data/local/tmp/spl_stock.bin"], timeout=120)
    if rc != 0 or "error" in (out or "").lower():
        raise ScriptError(f"adb push of restore\\splloader.bin failed: {out.strip()}")
    rc, out = run([adb, "-s", serial, "push", str(STOCK_BOOT_B_IMAGE), "/data/local/tmp/boot_b_stock.img"], timeout=300)
    if rc != 0 or "error" in (out or "").lower():
        raise ScriptError(f"adb push of restore\\boot_b.img failed: {out.strip()}")
    cmd = (
        "echo 0 > /sys/block/mmcblk0boot0/force_ro; "
        "echo 0 > /sys/block/mmcblk0boot1/force_ro; "
        "dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot0 bs=262144 count=1 conv=fsync; "
        "dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot1 bs=262144 count=1 conv=fsync; "
        "dd if=/data/local/tmp/boot_b_stock.img of=/dev/block/by-name/boot_b bs=1048576 conv=fsync; "
        "sync"
    )
    rc, out = adb_shell_su(adb, serial, cmd, timeout=240)
    if rc != 0:
        raise ScriptError(f"writing the stock boot chain failed (rc={rc}): {out.strip()}")
    run([adb, "-s", serial, "shell", "rm", "-f",
         "/data/local/tmp/spl_stock.bin", "/data/local/tmp/boot_b_stock.img"], timeout=30)
    result = check_boot_chain(adb, serial)
    if result is not True:
        raise ScriptError("boot-chain repair did not verify; re-check the hashes manually")
    print("Boot chain repaired: stock SPL (spl_a/spl_b) and stock boot_b restored and verified.")


def root_with_magisk(adb, fastboot, serial, image_path, apk_path):
    print("\n=== Magisk root ===")
    locked = adb_getprop(adb, serial, "ro.boot.flash.locked")
    if locked != "0":
        raise ScriptError(f"bootloader is still locked (flash.locked={locked!r}); unlock first")
    if is_magisk_running(adb, serial):
        print("Magisk is already running (magiskd). Nothing to do.")
        return
    if not image_path.exists():
        raise ScriptError(f"Magisk-patched init_boot image not found: {image_path}")
    image_sha = hashlib.sha256(image_path.read_bytes()).hexdigest()
    print(f"Image: {image_path} ({image_path.stat().st_size} bytes, sha256 {image_sha[:16]}...)")
    if image_sha != EXPECTED_IMAGE_SHA256:
        print("  [warn] image sha256 differs from the known V14 Magisk patch; make sure it matches your firmware")
    if apk_path and apk_path.exists():
        print("Installing Magisk app...")
        rc, out = run([adb, "-s", serial, "install", "-r", str(apk_path)], timeout=120)
        print("  " + (out.strip().splitlines()[-1] if out.strip() else f"rc={rc}"))
        if "Success" not in out:
            print("  [warn] Magisk APK install did not report Success; continuing")
    print("Rebooting to userspace fastboot (fastbootd)...")
    rc, out = run([adb, "-s", serial, "reboot", "fastboot"], timeout=30)
    if not wait_for_fastboot(fastboot, serial, timeout=90):
        raise ScriptError("fastboot device did not appear after 'adb reboot fastboot'")
    rc, out = run([fastboot, "-s", serial, "getvar", "is-userspace"], timeout=20)
    if "yes" not in (out or "").lower():
        raise ScriptError("device did not enter userspace fastboot (fastbootd)")
    print("In fastbootd.")
    rc, out = run([fastboot, "-s", serial, "getvar", "current-slot"], timeout=20)
    m = re.search(r"current-slot:\s*([ab])", out or "")
    slot = m.group(1) if m else "a"
    partition = f"init_boot_{slot}"
    print(f"Flashing {partition} via fastbootd...")
    rc, out = run([fastboot, "-s", serial, "flash", partition, str(image_path)], timeout=180)
    print((out or "").strip())
    if rc != 0 or "FAILED" in (out or "").upper():
        raise ScriptError(f"fastbootd flash of {partition} failed")
    print("Flash OK. Rebooting...")
    run([fastboot, "-s", serial, "reboot"], timeout=30)
    if not wait_for_adb(adb, serial, timeout=180):
        raise ScriptError("phone did not come back on ADB after flashing init_boot")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if adb_getprop(adb, serial, "sys.boot_completed") == "1":
            break
        time.sleep(2)
    else:
        raise ScriptError("android did not finish booting")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if is_magisk_running(adb, serial):
            break
        time.sleep(2)
    else:
        raise ScriptError("magiskd is not running after boot - root check failed")
    print("ROOT OK: magiskd is running as root.")
    print("Open the Magisk app on the phone to confirm; for adb shell root set")
    print("  Magisk -> Settings -> Superuser access -> Apps and ADB")
    check_boot_chain(adb, serial, quiet_if_unavailable=True)


def default_backup_dir(serial):
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path.cwd() / f"ulefone-note22-backup-{ts}"


def autod_checksum(data):
    even = len(data) & ~1
    if sys.byteorder == "little":
        total = sum(memoryview(data)[:even].cast("H"))
    else:
        total = sum(data[i] | (data[i + 1] << 8) for i in range(0, even, 2))
    if len(data) != even:
        total += data[-1]
    total = (total & 65535) + (total >> 16)
    total += total >> 16
    result = (~total) & 65535
    return ((result << 8) | (result >> 8)) & 65535


class AutoDLink:
    ALLOWED = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0C,
               0x0D, 0x10, 0x11, 0x12, 0x13, 0x1A, 0x21, 0x2D, 0x43}

    def __init__(self, port):
        self.port = port
        self.mode = "crc"
        self.transcode = True
        self.pending = bytearray()

    def receive(self, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            while self.pending and self.pending[0] != 0x7E:
                del self.pending[0]
            if self.pending:
                if self.transcode:
                    try:
                        end = self.pending.index(0x7E, 1)
                    except ValueError:
                        end = -1
                elif len(self.pending) >= 5:
                    end = 7 + struct.unpack_from(">H", self.pending, 3)[0]
                    if len(self.pending) <= end:
                        end = -1
                    elif self.pending[end] != 0x7E:
                        raise ScriptError("raw packet end marker mismatch")
                else:
                    end = -1
                if end >= 0:
                    encoded = bytes(self.pending[1:end])
                    del self.pending[:end + 1]
                    if not encoded:
                        continue
                    decoded = bytearray() if self.transcode else bytearray(encoded)
                    escaped = False
                    if self.transcode:
                        for byte in encoded:
                            if escaped:
                                decoded.append(byte ^ 0x20)
                                escaped = False
                            elif byte == 0x7D:
                                escaped = True
                            else:
                                decoded.append(byte)
                    if escaped or len(decoded) < 6:
                        raise ScriptError("malformed download packet")
                    kind, size = struct.unpack_from(">HH", decoded)
                    if len(decoded) != size + 6:
                        raise ScriptError("download packet length mismatch")
                    expected = struct.unpack_from(">H", decoded, len(decoded) - 2)[0]
                    body = bytes(decoded[:-2])
                    current = autod_checksum(body) if self.mode == "sum" else binascii.crc_hqx(body, 0)
                    if current == expected:
                        pass
                    elif kind == 0x81 and self.mode == "crc" and autod_checksum(body) == expected:
                        self.mode = "sum"
                    elif kind == 0x81 and self.mode == "sum" and binascii.crc_hqx(body, 0) == expected:
                        self.mode = "crc"
                    else:
                        raise ScriptError("download packet checksum mismatch")
                    return kind, bytes(decoded[4:-2])
            self.pending.extend(self.port.read(self.port.in_waiting or 1))
        raise TimeoutError("no valid download packet received")

    def handshake(self):
        self.port.write(b"\x7e")
        kind, payload = self.receive()
        if kind != 0x81:
            raise ScriptError("expected version reply")
        return payload

    def command(self, kind, payload=b"", timeout=8):
        if kind not in self.ALLOWED:
            raise ScriptError(f"command {kind:#x} not allowed")
        body = struct.pack(">HH", kind, len(payload)) + payload
        digest = binascii.crc_hqx(body, 0) if self.mode == "crc" else autod_checksum(body)
        raw = body + struct.pack(">H", digest)
        if self.transcode:
            raw = raw.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e")
        self.port.write(b"\x7e" + raw + b"\x7e")
        return self.receive(timeout)


def autod_expect(link, kind, payload=b"", wanted=0x80, timeout=15):
    reply, data = link.command(kind, payload, timeout)
    if reply != wanted:
        raise ScriptError(f"AutoD command {kind:#x} rejected: {reply:#x}")
    return data


def decode_gpt(data):
    block_size = 512
    if data[510:512] != b"\x55\xaa" or data[512:520] != b"EFI PART":
        raise ScriptError("read succeeded but no valid MBR/GPT header was found")
    header_size, header_crc = struct.unpack_from("<II", data, 512 + 12)
    if not 92 <= header_size <= block_size:
        raise ScriptError("unexpected GPT header length")
    header = bytearray(data[512:512 + header_size])
    struct.pack_into("<I", header, 16, 0)
    if binascii.crc32(header) & 0xFFFFFFFF != header_crc:
        raise ScriptError("GPT header CRC mismatch")
    entries_lba, count, entry_size, entries_crc = struct.unpack_from("<QIII", data, 512 + 72)
    start = entries_lba * block_size
    table = data[start:start + count * entry_size]
    if len(table) != count * entry_size or binascii.crc32(table) & 0xFFFFFFFF != entries_crc:
        raise ScriptError("GPT partition-entry CRC mismatch or truncated table")
    parts = []
    for i in range(count):
        entry = table[i * entry_size:(i + 1) * entry_size]
        if entry[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        name = entry[56:128].decode("utf-16le").split("\0", 1)[0]
        parts.append({"name": name, "first_lba": first, "last_lba": last,
                      "bytes": (last - first + 1) * block_size})
    return parts


def autod_read_to_file(link, name, size, target, offset=0, step=0xF000):
    if len(name) >= 36 or not (0 < size < 2**64) or offset < 0:
        raise ScriptError("invalid read bounds/name")
    wide = offset + size >= 2**32
    select = name.encode("utf-16le").ljust(72, b"\0")
    select += struct.pack("<QQ", offset + size, 0) if wide else struct.pack("<I", offset + size)
    autod_expect(link, 0x10, select)
    digest = hashlib.sha256()
    received = 0
    started = last_report = time.monotonic()
    try:
        with open(target, "wb") as f:
            while received < size:
                length = min(step, size - received)
                where = offset + received
                request = struct.pack("<IQ", length, where) if wide else struct.pack("<II", length, where)
                chunk = autod_expect(link, 0x11, request, wanted=0x93, timeout=30)
                if len(chunk) != length:
                    raise ScriptError(f"short read at {where:#x}: {len(chunk)}/{length}")
                f.write(chunk)
                digest.update(chunk)
                received += len(chunk)
                now = time.monotonic()
                if now - last_report >= 10:
                    rate = received / max(now - started, 1e-6) / 2**20
                    print(f"    {target.name}: {received}/{size} ({100 * received / size:.1f}%) {rate:.1f} MiB/s", flush=True)
                    last_report = now
    finally:
        autod_expect(link, 0x12)
    if received != size:
        raise ScriptError(f"incomplete read: {received}/{size}")
    return digest.hexdigest()


def do_backup(adb, serial, backup_dir, full=True):
    try:
        import serial as pyserial
        from serial.tools import list_ports
    except ImportError:
        raise ScriptError("pyserial is required for the AutoD backup (pip install pyserial)")

    print("\n=== Full backup before unlock/root (AutoD, read-only) ===")
    backup_dir.mkdir(parents=True, exist_ok=True)
    print(f"Backup directory: {backup_dir}")

    rc, props_text = run([adb, "-s", serial, "shell", "getprop"], timeout=30)
    (backup_dir / "device-props.txt").write_text(props_text or "", encoding="utf-8")
    rc, dev_text = run([adb, "devices", "-l"], timeout=20)
    (backup_dir / "adb-devices.txt").write_text(dev_text or "", encoding="utf-8")

    print("Rebooting to U-Boot AutoD downloader (adb reboot autodloader)...")
    run([adb, "-s", serial, "reboot", "autodloader"], timeout=30)

    deadline = time.monotonic() + 60
    port_name = None
    while time.monotonic() < deadline:
        targets = [p for p in list_ports.comports() if p.vid == 0x1782 and p.pid == 0x4D00]
        if len(targets) == 1:
            port_name = targets[0].device
            break
        time.sleep(0.5)
    if not port_name:
        raise ScriptError("AutoD download device (VID 1782:4D00) did not appear; no backup done")
    print(f"Connected: {port_name}")

    manifest = {}
    with pyserial.Serial(port_name, 115200, timeout=0.1, write_timeout=5,
                         dsrdtr=False, rtscts=False) as port:
        port.dtr = False
        port.rts = False
        link = AutoDLink(port)
        version = link.handshake()
        if not version.startswith(b"SPRD4:AutoD"):
            raise ScriptError(f"unexpected download mode version: {version!r}")
        autod_expect(link, 0x00)
        autod_expect(link, 0x04, timeout=15)
        if not link.handshake().startswith(b"SPRD4:AutoD"):
            raise ScriptError("unexpected second-stage download mode")
        autod_expect(link, 0x00)
        reply, info = link.command(0x04, timeout=15)
        if reply not in (0x80, 0x96):
            raise ScriptError("AutoD stage transition failed")
        (backup_dir / "loader-info.bin").write_bytes(info)
        flags = {}
        if info.startswith(b"newt"):
            off = 4
            while off + 4 <= len(info):
                tag, size = struct.unpack_from("<HH", info, off)
                off += 4
                if off + size > len(info):
                    break
                flags[tag] = int.from_bytes(info[off:off + size], "little")
                off += size
        if flags.get(0):
            autod_expect(link, 0x21)
            link.transcode = False

        def read_gpt_bytes():
            buf = bytearray()
            autod_expect(link, 0x10, "user_partition".encode("utf-16le").ljust(72, b"\0") + struct.pack("<I", 32768))
            try:
                while len(buf) < 32768:
                    length = min(4096, 32768 - len(buf))
                    chunk = autod_expect(link, 0x11, struct.pack("<II", length, len(buf)), wanted=0x93)
                    buf.extend(chunk)
            finally:
                autod_expect(link, 0x12)
            return bytes(buf)

        gpt1 = read_gpt_bytes()
        gpt2 = read_gpt_bytes()
        if gpt1 != gpt2:
            raise ScriptError("repeated GPT reads differ")
        parts = decode_gpt(gpt1)
        (backup_dir / "pgpt-primary.bin").write_bytes(gpt1)
        (backup_dir / "partition-table.json").write_text(json.dumps(parts, indent=2), encoding="utf-8")
        print(f"GPT OK: {len(parts)} partitions")

        def save(name, size, fname, offset=0):
            target = backup_dir / fname
            print(f"  reading {fname} ({size} bytes)...", flush=True)
            sha = autod_read_to_file(link, name, size, target, offset)
            manifest[fname] = {"partition": name, "offset": offset, "bytes": size, "sha256": sha}
            print(f"  saved {fname}  sha256 {sha[:16]}...", flush=True)

        by_name = {p["name"]: p for p in parts}
        priorities = ["init_boot_a", "init_boot_b", "boot_a", "boot_b",
                      "vendor_boot_a", "vendor_boot_b", "uboot_a", "uboot_b",
                      "prodnv", "miscdata", "misc", "persist", "metadata", "calinv"]
        priorities += [p["name"] for p in parts if p["name"].startswith(
            ("trustos", "sml_", "teecfg_", "vbmeta", "l_fixnv", "l_runtimenv", "l_deltanv", "avbmeta"))]
        for name in dict.fromkeys(priorities):
            p = by_name.get(name)
            if p:
                save("user_partition", p["bytes"], name + ".img", p["first_lba"] * 512)

        if full:
            total = (struct.unpack_from("<Q", gpt1, 512 + 32)[0] + 1) * 512
            free = shutil.disk_usage(str(backup_dir)).free
            print(f"Full eMMC user area: {total} bytes ({total / 2**30:.1f} GiB); free disk: {free / 2**30:.1f} GiB")
            if free < total + 2**30:
                raise ScriptError("not enough free disk space for the full eMMC backup; free space or use --no-full-backup")
            save("user_partition", total, "emmc-user-area.img", 0)

        try:
            save("splloader", 256 * 1024, "splloader-256KiB.bin", 0)
        except Exception as exc:
            print(f"  splloader read failed: {exc}")
            manifest["splloader-256KiB.bin"] = {"status": "failed", "error": str(exc)}

        (backup_dir / "backup-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        (backup_dir / "BACKUP-RESULT.txt").write_text(
            "AutoD read-only backup completed before unlock/root.\n"
            f"entries: {len(manifest)}\n"
            f"full eMMC image: {'yes' if full else 'no'}\n", encoding="utf-8")
        print("Backup saved:", backup_dir)

        try:
            link.command(0x05, timeout=5)
            print("Device reset sent.")
        except Exception as exc:
            print(f"reset send failed: {exc}")

    if not wait_for_adb(adb, serial, timeout=240):
        raise ScriptError("phone did not return to Android after the backup reboot")
    print("Phone is back in Android after the backup.")


def status(adb, fastboot, serial_arg, force):
    print(f"adb     : {adb}")
    print(f"fastboot: {fastboot}")
    try:
        serial = select_note22(adb, serial_arg)
    except ScriptError as exc:
        print(f"Model check: FAILED - {exc}")
        return 1
    props = collect_props(adb, serial)
    ok = print_model_report(props, force=force)
    print(f"serial: {serial}")
    if not ok:
        print("Result: connected device is NOT the expected Ulefone Note 22 / firmware.")
        return 1
    print("Result: connected device matches Ulefone Note 22 (GQ3295RW1).")
    locked = props.get("ro.boot.flash.locked") == "1"
    print(f"Bootloader: {'LOCKED' if locked else 'UNLOCKED'}")
    print(f"Root: {'yes (magiskd running)' if is_magisk_running(adb, serial) else 'no'}")
    check_boot_chain(adb, serial)
    return 0


def main():
    ap = argparse.ArgumentParser(description="Unlock bootloader + Magisk root for Ulefone Note 22 (GQ3295RW1)")
    ap.add_argument("--serial", help="ADB serial (auto-detected when omitted)")
    ap.add_argument("--adb", help="path to adb executable")
    ap.add_argument("--fastboot", help="path to fastboot executable")
    ap.add_argument("--image", default=str(DEFAULT_IMAGE), help="Magisk-patched init_boot image")
    ap.add_argument("--apk", default=str(DEFAULT_APK), help="Magisk app APK")
    ap.add_argument("--yes", action="store_true", help="skip the 'Type UNLOCK' data-wipe confirmation for the bootloader unlock (physical USB/key prompts remain)")
    ap.add_argument("--force", action="store_true", help="allow a different build fingerprint than V14")
    ap.add_argument("--status", action="store_true", help="only check model/lock/root state and exit")
    ap.add_argument("--backup-dir", help="backup destination (default: .\\ulefone-note22-backup-<timestamp>)")
    ap.add_argument("--skip-backup", action="store_true", help="skip the AutoD full backup before unlock/root")
    ap.add_argument("--no-full-backup", action="store_true", help="back up GPT + critical partitions only (no 31 GiB eMMC image)")
    ap.add_argument("--backup-only", action="store_true", help="perform the backup and exit")
    ap.add_argument("--repair-boot-chain", action="store_true",
                    help="restore stock SPL (spl_a/spl_b) and boot_b from restore\\ via rooted Android, verify, and exit")
    args = ap.parse_args()

    adb = find_tool("adb", args.adb)
    fastboot = find_tool("fastboot", args.fastboot)

    if args.repair_boot_chain:
        serial = select_note22(adb, args.serial)
        props = collect_props(adb, serial)
        if not print_model_report(props, force=args.force):
            raise ScriptError(
                "connected device does not match the expected Ulefone Note 22 / firmware; aborting"
            )
        repair_boot_chain(adb, serial)
        return

    if args.status:
        sys.exit(status(adb, fastboot, args.serial, args.force))

    serial = select_note22(adb, args.serial)
    props = collect_props(adb, serial)
    if not print_model_report(props, force=args.force):
        raise ScriptError(
            "connected device does not match the expected Ulefone Note 22 / firmware; aborting"
        )

    locked = props.get("ro.boot.flash.locked") == "1"
    rooted = is_magisk_running(adb, serial)

    if (args.backup_only or not args.skip_backup) and (args.backup_only or not rooted):
        backup_dir = Path(args.backup_dir) if args.backup_dir else default_backup_dir(serial)
        do_backup(adb, serial, backup_dir, full=not args.no_full_backup)
        props = collect_props(adb, serial)
        if not print_model_report(props, force=args.force):
            raise ScriptError("device no longer matches the expected model after backup; aborting")
        locked = props.get("ro.boot.flash.locked") == "1"

    if args.backup_only:
        print("Backup-only run finished.")
        return

    if locked:
        unlock_bootloader(adb, fastboot, serial, args.yes)
        print("\nAll done (unlock).")
        return
    print("Bootloader already unlocked - skipping unlock.")

    root_with_magisk(adb, fastboot, serial, Path(args.image), Path(args.apk))
    print("\nAll done.")


if __name__ == "__main__":
    try:
        main()
    except ScriptError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        sys.exit(130)
