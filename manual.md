# `ulefone_note22_unlock_root.py` — Usage Manual

Automation helper for the **Ulefone Note 22** (`GQ3295RW1`, `GQ3295-RW1_EEA_V14`, SC9863A).
It performs the **model check**, a **read-only AutoD backup**, and **Magisk root via userspace
fastboot (fastbootd)** — on a phone whose bootloader is **already unlocked**.

> The bootloader unlock itself is **NOT** done by this script: `fastboot oem unlock` is rejected
> on this phone. Unlocking is the custom SPL/cboot exploit chain documented in
> `ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md` (section 2). Run this script after unlock.

---

## Requirements

- Windows PC with Python 3 and **pyserial** (`pip install pyserial`) — needed for the AutoD backup.
- `adb` and `fastboot` on `PATH` (Android SDK platform-tools) — or pass `--adb` / `--fastboot`.
- Phone booted in Android with **USB debugging** enabled (accept the "Allow USB debugging" prompt).
- Phone must match the expected identity — the script aborts otherwise:
  - `ro.product.device` = `GQ3295RW1`
  - `ro.product.model` = `Note 22`
  - `ro.product.name` = `GQ3295RW1_EEA`
  - `ro.build.display.id` = `GQ3295-RW1_EEA_V14`
  - `ro.board.platform` = `sp9863a`, `ro.hardware` = `s9863a1h10_go`
- Files used by default (next to the script):
  - `magisk_patched-31100_TLMS9.img` — Magisk v31.1 patched `init_boot` for V14
    (SHA-256 `07a405705395c059ae7ef89fe165701b797f849366096d54d1a9b555d5c64b80`)
  - `Magisk-v31.1.apk` — Magisk app

---

## What the script does

1. **Model check** — reads the props above and prints an OK/FAIL table. Aborts on mismatch
   (unless `--force` for a different build fingerprint).
2. **Backup (AutoD, read-only)** — `adb reboot autodloader` → U-Boot AutoD (`SPRD4:AutoD`):
   - reads + CRC-validates the GPT (`pgpt-primary.bin`, `partition-table.json`)
   - reads critical partitions (`init_boot_a/b`, `boot_a/b`, `vendor_boot_a/b`, `uboot_a/b`,
     `prodnv`, `miscdata`, `misc`, `persist`, `metadata`, `calinv`, `trustos_*`, `sml_*`,
     `teecfg_*`, `vbmeta*`, `avbmeta*`, …)
   - reads `splloader-256KiB.bin`
   - with default (`--no-full-backup` not set) reads the full eMMC user area to
     `emmc-user-area.img` (~31 GiB, ~18 MB/s ≈ 30 min; checks free disk space first)
   - writes `backup-manifest.json` (SHA-256 per file), `device-props.txt`, `BACKUP-RESULT.txt`
   - resets, waits for Android to come back
   - Destination: `.\ulefone-note22-backup-<timestamp>\` (or `--backup-dir PATH`)
   - Skipped automatically if Magisk is already active; use `--skip-backup` to skip.
3. **Bootloader unlock** — if `ro.boot.flash.locked` is `1` (locked), the script runs the manual
   §2 custom SPL/cboot exploit chain (it does NOT call `fastboot oem unlock` — that path fails):
   - asks you to type `UNLOCK` (all user data is erased; `--yes` skips only this confirmation)
   - AutoD: writes `exploit_dev\hash_test\fdl2-cboot-for-boot_b.bin` to `boot_b` (verified readback)
   - AutoD: writes zeros to `splloader` and `splloader_bak` → phone falls into BootROM SPRD3
   - prompts you for the physical BootROM sequence (unplug USB → hold Power ~15 s → release →
     wait ~3 s → hold Volume Down + plug USB → hold ~3 s), then chainloads
     `exploit_dev\spl-load-cboot-boot_b.bin` with `spd_dump`; you confirm the screen shows
     `INFO: LOCK FLAG IS : UNLOCK!!!`
   - prompts for BootROM again and chainloads `unlock_work\u-boot-spl-16k-sign.bin` (stock SPL)
   - wipes `userdata` + `metadata` via fastboot and restores stock `splloader`, `splloader_bak`,
     `boot_b` via AutoD (verified readback)
   - the script then stops: complete the Android setup wizard, enable USB debugging and re-run
     with `--skip-backup` to root. Logs go to `.\ulefone-note22-unlock-logs-<timestamp>\`.
4. **Root (Magisk)** — if unlocked and not yet rooted:
   - installs the Magisk APK (`adb install -r`)
   - `adb reboot fastboot` → waits for **userspace fastboot** (`fastboot getvar is-userspace` = yes)
   - `fastboot flash init_boot_<slot> magisk_patched-31100_TLMS9.img`
     (partition name from `fastboot getvar current-slot`, e.g. `init_boot_a`)
   - `fastboot reboot`, waits for `sys.boot_completed=1`
   - verifies `magiskd` is running (`ps -A`) → prints `ROOT OK`
   - NOTE: the bootloader's own `fastboot`/AutoD path is deliberately **not** used: U-Boot runs
     `secure_avb_verify_image()` on a modified `init_boot` and panics/resets.
5. **Boot-chain check** — after root (and in `--status` when `adb shell su` works), verifies that
   the eMMC boot chain is stock: first 256 KiB of `spl_a` (`mmcblk0boot0`) and `spl_b`
   (`mmcblk0boot1`) = SHA-256 `735d2b7e…`, `boot_b` = SHA-256 `03fa529b…`. A leftover
   modified/experimental SPL from a failed AutoD `splloader` restore causes a ~73 s reboot loop
   (kernel freezes ~47 s after start). `--repair-boot-chain` writes `restore\splloader.bin` to both
   boot partitions and `restore\boot_b.img` to `boot_b` via rooted Android and re-verifies.

---

## Supported options

| Option | Default | Description |
| --- | --- | --- |
| `--status` | off | Only check the connected phone: model/firmware report, `Bootloader: LOCKED/UNLOCKED`, `Root: yes/no`, and (when `adb shell su` works) the eMMC boot-chain hashes (`spl_a`/`spl_b` first 256 KiB, `boot_b`); exit code 0 if the device matches, 1 otherwise. No changes made. |
| `--repair-boot-chain` | off | From rooted Android (`adb shell su`), restore stock `restore\splloader.bin` to both `mmcblk0boot0`/`mmcblk0boot1` (`spl_a`/`spl_b`) and `restore\boot_b.img` to `boot_b`, then verify the hashes and exit. Fixes the leftover-modified-SPL ~73 s reboot loop (and a `boot_b` still holding the DHTB exploit payload). |
| `--serial SERIAL` | auto-detect | ADB serial of the Note 22. Needed when more than one device is connected. Auto-detection picks the device matching the Note 22 model props. |
| `--adb PATH` | `PATH`, then Android SDK platform-tools | Path to `adb.exe`. |
| `--fastboot PATH` | `PATH`, then Android SDK platform-tools | Path to `fastboot.exe`. |
| `--image PATH` | `.\magisk_patched-31100_TLMS9.img` | Magisk-patched `init_boot` image to flash. |
| `--apk PATH` | `.\Magisk-v31.1.apk` | Magisk app APK to install. |
| `--yes` | off | Skip the `Type UNLOCK` data-wipe confirmation for the bootloader unlock (the physical USB/power-key prompts still require you). |
| `--force` | off | Allow a build fingerprint other than `GQ3295-RW1_EEA_V14` (use with a matching `--image`). |
| `--backup-dir PATH` | `.\ulefone-note22-backup-<timestamp>` | Backup destination folder. |
| `--skip-backup` | off | Skip the AutoD backup before rooting. |
| `--no-full-backup` | off | Back up GPT + critical partitions only (skip the 31 GiB `emmc-user-area.img`). |
| `--backup-only` | off | Run the AutoD backup, then exit (no root/flash). |

Exit codes: `0` success · `1` error (`ERROR: ...` on stderr) · `130` Ctrl+C.

---

## Example commands

```powershell
# 1) Check the phone (no changes)
python ulefone_note22_unlock_root.py --status

# 2) Normal run: AutoD backup, then bootloader unlock if locked (interactive: physical
#    BootROM key sequence + on-screen confirmation), then Magisk root via fastbootd.
#    On a locked phone the run stops after the unlock + data wipe; finish the Android
#    setup wizard, re-enable USB debugging, then run with --skip-backup to root.
python ulefone_note22_unlock_root.py
python ulefone_note22_unlock_root.py --skip-backup

# 3) Backup only (quick: GPT + critical partitions, no 31 GiB image)
python ulefone_note22_unlock_root.py --backup-only --no-full-backup

# 4) Backup only, full, to a custom folder
python ulefone_note22_unlock_root.py --backup-only --backup-dir D:\note22-backup

# 5) Root without the automatic backup (e.g. backup already made)
python ulefone_note22_unlock_root.py --skip-backup

# 6) Multiple phones connected / custom tools / custom image
python ulefone_note22_unlock_root.py --serial <serial>
python ulefone_note22_unlock_root.py --adb "C:\platform-tools\adb.exe" --fastboot "C:\platform-tools\fastboot.exe"
python ulefone_note22_unlock_root.py --image .\my_patched_init_boot.img --apk .\Magisk.apk

# 7) Repair the eMMC boot chain (stock SPL + boot_b) from rooted Android
#    (fixes the ~73 s reboot loop caused by a leftover modified SPL from a failed AutoD restore)
python ulefone_note22_unlock_root.py --repair-boot-chain
```

---

## What the script does NOT do

- **Use `fastboot oem unlock`.** It returns `Unlock bootloader fail.` on a locked Note 22. The
  script performs the custom SPL/cboot unlock chain instead (manual §2), which needs the physical
  USB/power-button steps at the prompts.
- Root immediately after unlocking: unlocking wipes userdata, so the script stops after the unlock
  and asks you to finish the setup wizard, re-enable USB debugging, then re-run with `--skip-backup`.
- Flash through the bootloader's fastboot or AutoD write path (modified `init_boot` → U-Boot
  `secure_avb_verify_image` panic). Root flashing is done through **fastbootd** only.
- `su` access for `adb shell`: after rooting, set **Magisk → Settings → Superuser access →
  Apps and ADB** if you need `adb shell su`.

---

## Troubleshooting

| Message | Meaning / fix |
| --- | --- |
| `no ADB devices found` | Connect USB, enable USB debugging, accept the prompt. |
| `device ... is in state 'unauthorized'` | Accept the "Allow USB debugging" prompt on the phone. |
| `no connected device matches Ulefone Note 22 (GQ3295RW1)` | Wrong phone/model connected, or another phone is selected — pass `--serial`. |
| `pyserial is required for the AutoD backup` | `pip install pyserial`. |
| `AutoD download device (VID 1782:4D00) did not appear` | `adb reboot autodloader` failed to enter AutoD; retry / power-cycle the phone. |
| `not enough free disk space for the full eMMC backup` | Free ~33 GiB, or use `--no-full-backup`. |
| `This phone is LOCKED, and the Ulefone Note 22 bootloader is NOT unlocked by fastboot oem unlock` | Unlock first (manual §2), then re-run. |
| `device did not enter userspace fastboot (fastbootd)` | Make sure Android boots normally, then retry; `adb reboot fastboot` must show `is-userspace: yes`. |
| `magiskd is not running after boot - root check failed` | Check the Magisk app / image matches the firmware build. |
| `bootloader still locked after unlock` / `flash.locked` | Device not actually unlocked. |
| `Boot chain spl_a/spl_b: MISMATCH` or `Boot chain boot_b: MISMATCH` | The post-unlock restore did not complete: a modified/experimental SPL is still in `mmcblk0boot0/1` and/or `boot_b` still holds the DHTB exploit payload. Run `python ulefone_note22_unlock_root.py --repair-boot-chain` from rooted Android (needs `adb shell su`), or follow manual §2 step 6 / §4. |
| Phone reboots every ~73 s while Android runs (kernel freezes ~47 s after boot) | Leftover modified SPL in `spl_a`/`spl_b` from the unlock work. It is not an app/Magisk/thermal issue and a battery pull does not fix it — run `--repair-boot-chain` (or restore `restore\splloader.bin` to both `mmcblk0boot0`/`mmcblk0boot1` and `restore\boot_b.img` to `boot_b` and verify the hashes). |

---

## Related files in this kit

- `ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md` — full manual (model check, backup, unlock exploit,
  root, recovery/rollback, gotchas)
- `README.txt` — short contents list of this kit
- `exploit_dev\`, `unlock_work\`, `cve\itel_vision_3\`, `restore\` — artifacts for the manual
  unlock/recovery procedure
- The full eMMC backup and `research\` folder (~30 GB) are not included in this repo.
