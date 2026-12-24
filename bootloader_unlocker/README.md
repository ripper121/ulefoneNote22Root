# Ulefone Note 22 Bootloader Unlocker

Unlocks the bootloader of an **Ulefone Note 22** (model `GQ3295RW1`, build `GQ3295-RW1_EEA_V14`) via a BootROM SPL/cboot chainload, then flashes bundled stock boot-chain images and boots Android.

> **WARNING**
> - Use only on **your own** Ulefone Note 22 with the matching build.
> - This **erases all user data** (`userdata`, `metadata`, `cache`), wipes the phone, and triggers a factory reset.
> - Keep the **battery inserted** and the **USB cable connected** during every step.
> - Do not disconnect USB while flashing.

## Requirements

- Windows PC with Python 3 installed
- `adb.exe` and `fastboot.exe` from Android SDK platform-tools, in `PATH` or one of:
  - `%LOCALAPPDATA%\Android\Sdk\platform-tools`
  - `C:\platform-tools`
- Python package `pyserial`:

```powershell
pip install pyserial
```

- Phone battery inserted, USB cable, and (for BootROM) a working data cable.

## Folder contents

| Path | Purpose |
| --- | --- |
| `unlock_note22.py` | Main unlock script |
| `tools/` | `spd_dump.exe`, `Channel.ini`, `Channel9.dll`, SPL payloads (`spl-stage-fdl2-bootb.bin`, `spl-load-cboot-boot_b.bin`, `custom_exec_no_verify_4ee8.bin`) |
| `stock/` | Stock boot-chain images (`boot`, `init_boot`, `vendor_boot`, `dtb`, `dtbo`, `trustos`, `sml`, `uboot`, `teecfg`, `vbmeta*`, `avbmeta_rs_*`, `misc`) and `manifest.json` with SHA-256 hashes |
| `logs/` | Raw per-command output logs created at runtime |
| `unlock_log.md` | Human-readable run log created/updated at runtime |

The script verifies the SHA-256 hashes of all tool binaries and stock images before doing anything. Do not modify files in `tools/` or `stock/`.

## Quick check (no changes)

Verify that required files, hashes and `adb`/`fastboot` are ready, and list connected devices:

```powershell
python unlock_note22.py --check
```

## Full unlock

1. Back up anything important — the phone will be wiped.
2. Open PowerShell in the `bootloader_unlocker` folder.
3. Run:

```powershell
python unlock_note22.py
```

Optionally target a specific device serial:

```powershell
python unlock_note22.py --serial <SERIAL>
```

Or skip the typed confirmation:

```powershell
python unlock_note22.py --yes
```

Other options:

| Option | Description |
| --- | --- |
| `--check` | Verify files/hashes and show connected devices, then exit |
| `--serial SERIAL` | Target a specific phone serial |
| `--yes` | Skip typing `UNLOCK` to confirm |
| `--max-unlock-attempts N` | Max BootROM chainload attempts (default `6`) |

## What the script does

1. **Preflight** — checks `pyserial`, `adb`, `fastboot`, tool binaries, stock images and hashes.
2. **Confirm** — warns about data wipe; asks you to type `UNLOCK`.
3. **Fastboot check** — asks you to boot into Fastboot, then tests whether the bootloader is already unlocked by flashing `misc`.
4. **BootROM unlock** (if still locked):
   - You are prompted to enter **BootROM**: unplug USB -> hold Power ~15 s until off -> release -> wait 3 s -> hold Volume Down -> plug USB in -> keep holding ~3 s.
   - The phone should appear as **SPRD U2S Diag / COM30** (`VID 0x1782`, `PID 0x4D00`) with a black screen.
   - The script stages an SPL payload into `boot_b`, chainloads the unlock SPL, and asks you to confirm the phone shows `Flag is Unlocked` / `INFO: LOCK FLAG IS : UNLOCK!!!` (even briefly).
   - If not confirmed, it retries the BootROM sequence up to `--max-unlock-attempts` times and re-stages the payload every other attempt.
5. **Verify unlock** — returns to Fastboot and confirms `misc` can be written.
6. **Flash stock images** — flashes all partitions in `stock/` in order, then erases `userdata`, `metadata`, `cache`.
7. **Reboot and verify** — reboots to Android, waits for ADB, and verifies:
   - `ro.boot.flash.locked=0`
   - `ro.boot.verifiedbootstate=orange`
   - `sys.boot_completed=1`

If the phone asks to allow USB debugging, tap **Allow**.

## Result

On success the script prints `SUCCESS: bootloader unlocked and Android booted` and returns exit code `0`. Progress and any errors are recorded in `unlock_log.md` and `logs/`.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `pyserial is not installed` | Run `pip install pyserial` |
| `adb.exe` / `fastboot.exe not found` | Install Android SDK platform-tools or place them in `C:\platform-tools` |
| `hash mismatch` | Do not edit files in `tools/` or `stock/`; re-download the package if needed |
| Fastboot device not detected | Re-check battery is in, USB connected, and Volume Down + Power boot sequence |
| BootROM port not detected | Re-check battery is in, follow the unplug/Power/Volume Down sequence, and check for `SPRD U2S Diag (COM30)` in Device Manager |
| Phone boots but ADB unauthorized | Tap **Allow** on the "Allow USB debugging" prompt |
| Unlock screen not seen | Let the script retry; keep battery and USB connected |
