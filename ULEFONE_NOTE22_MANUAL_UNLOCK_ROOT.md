# Ulefone Note 22 — Manual Bootloader Unlock & Root Guide

Target device: **Ulefone Note 22** — model `Note 22`, device `GQ3295RW1`, product `GQ3295RW1_EEA`,
build `GQ3295-RW1_EEA_V14`, SoC `sp9863a` (`s9863a1h10_go`), Android 16 / API 36.
Tested on `GQ3295RW1_EEA` with build `GQ3295-RW1_EEA_V14` (incremental `61008`).

Automated alternative: `ulefone_note22_unlock_root.py` (run `--status` to check the phone;
on an unlocked phone it does backup + root).

---

## Files you need

`adb` and `fastboot` (Android SDK platform-tools) must be on your `PATH`.

Paths below are relative to this unlock-kit folder:

| File | Relative path |
| --- | --- |
| Magisk-patched `init_boot` for V14 | `magisk_patched-31100_TLMS9.img` |
| Magisk app APK (v31.1 / 31100) | `Magisk-v31.1.apk` |
| Stock restore files (splloader, splloader_bak, boot_b) | `restore\` |
| Unlock payloads + helper scripts | `exploit_dev\`, `unlock_work\`, `cve\itel_vision_3\` |

For the script's `--image` / `--apk` defaults, put `magisk_patched-31100_TLMS9.img` and
`Magisk-v31.1.apk` next to `ulefone_note22_unlock_root.py`, or pass `--image` / `--apk`.

`magisk_patched-31100_TLMS9.img` SHA-256:
`07a405705395c059ae7ef89fe165701b797f849366096d54d1a9b555d5c64b80` (8,388,608 bytes).

When more than one phone is attached, always select the Note 22 with `-s <serial>`.
Get the serial from `adb devices`.

---

## 0. Check that the phone is the right model

```powershell
adb devices -l
```

If the phone is not listed as `device`, connect USB, enable USB debugging and accept
the "Allow USB debugging" prompt on the phone.

Replace `<serial>` with the Note 22 serial, then verify:

```powershell
adb -s <serial> shell getprop ro.product.manufacturer   # Ulefone
adb -s <serial> shell getprop ro.product.device         # GQ3295RW1
adb -s <serial> shell getprop ro.product.model          # Note 22
adb -s <serial> shell getprop ro.product.name           # GQ3295RW1_EEA
adb -s <serial> shell getprop ro.board.platform         # sp9863a
adb -s <serial> shell getprop ro.hardware               # s9863a1h10_go
adb -s <serial> shell getprop ro.build.display.id       # GQ3295-RW1_EEA_V14
adb -s <serial> shell getprop ro.boot.slot_suffix       # _a
adb -s <serial> shell getprop ro.boot.flash.locked      # 1 = locked, 0 = unlocked
adb -s <serial> shell getprop ro.boot.verifiedbootstate # green = locked, orange = unlocked
```

Do not continue if `ro.product.device` is not `GQ3295RW1` or `ro.build.display.id` is not
`GQ3295-RW1_EEA_V14` (the Magisk image is built from the V14 stock `init_boot`; patch the
phone's own `init_boot` with Magisk if the firmware differs).

The script does the same check: `python ulefone_note22_unlock_root.py --status`.

---

## 1. Prerequisites

1. Charge the battery ( > 50 %). The phone has a removable battery.
2. On the phone: **Settings → About phone → tap "Build number" 7 times** to enable Developer options.
3. **Settings → System → Developer options**:
   - **OEM unlocking** = ON
   - **USB debugging** = ON
4. Connect USB and accept the debugging prompt.

---

## 1b. Backup before you change anything

Unlocking wipes userdata and rooting rewrites `init_boot`. Take a read-only backup over the
U-Boot AutoD downloader first.

Automatic (the script does this before unlock/root, unless `--skip-backup`):

```powershell
python ulefone_note22_unlock_root.py --backup-only                    # full backup incl. 31 GiB eMMC image
python ulefone_note22_unlock_root.py --backup-only --no-full-backup   # GPT + critical partitions only
```

Output (default, relative to the current directory): `.\ulefone-note22-backup-<timestamp>\`
(or `--backup-dir`): `pgpt-primary.bin`, `partition-table.json`, critical partition `*.img`
files, `splloader-256KiB.bin`, `emmc-user-area.img` (full option, ~18 MB/s ≈ 30 min),
`backup-manifest.json` (SHA-256 per file), `device-props.txt`.

Manual (same method as the 2026-12-15 backup, using the research scripts —
these scripts are **not included** in this repo; use the script's `--backup-only` instead):

```powershell
adb -s <serial> reboot autodloader
# wait for the "SPRD U2S Diag (COMxx)" port to appear
python research\readback_autod.py   # not included here
#   -> creates flash-readback-<timestamp>\ with GPT + partition-table.json; AutoD stays initialized
python research\backup_flash.py   # not included here "<that folder>"
#   -> critical partitions + full emmc-user-area.img + splloader + manifest (resumable)
```

Do not continue to the unlock if the backup fails.

---

## 2. Unlock the bootloader (custom SPL/cboot exploit — erases all user data)

> **Important:** this Ulefone Note 22 does **NOT** unlock with `fastboot oem unlock`
> (it returns `FAILED (remote: 'Unlock bootloader fail.')`). The identifier-token tool
> (`patrislav1/unisoc-unlock`), UMT Unisoc Online, and the CVE-2022-38694 / FDL1 route
> (`spd_dump exec_addr 0x4ee8`, Itel/Hisense/Note 19 FDL1s) were all tried and fail on
> this T7100/SC9863A Android 16 build.
>
> The unlock that **worked** (2026-12-19) is a **custom SPL/cboot exploit chain**:
> a **hash-fixed patched SPL** (DHTB SHA-256 recomputed — BootROM does not enforce the
> RSA/SIMGHDR signature on SPL) is chainloaded from **BootROM SPRD3** via
> `spd_dump fdl <spl> 0x5000` (no `exec_addr`). It loads a staged `fdl2-cboot`
> (Itel Vision 3 patched U-Boot unlock payload) from **`boot_b`** (written there via AutoD).
> Its patched boot path calls `set_lock_status(1)` → TrustOS SMC `0xb4000020` op `0x31`
> → writes the signed unlock marker to **`miscdata@0x2000`** (64 bytes:
> 32-byte ciphertext prefix + 16-byte tag ×2). The phone then shows
> `INFO: LOCK FLAG IS : UNLOCK!!!`.

Full artifacts (device/firmware-specific) live in the 2026-12-19 unlock work folder:
`exploit_dev\` (`build_payloads.py`, `run_spd_poll.py`, `autod_write_multi.py`,
`spl-load-cboot-boot_b.bin`, `fdl2-cboot.bin`, stock backups).

Outline of the unlock as executed (do the backup in section 1b first!):

1. Booted Android → `adb -s <serial> shell reboot autodloader` (correct spelling!) → AutoD
   (`SPRD4:AutoD`). Write the 4096-aligned padded `fdl2-cboot.bin` (720,896 B,
   sha256 `10143d01…`) to **`boot_b`** with the AutoD writer (`autod_write_multi.py`) and
   verify readback. (Direct AutoD/fastboot writes to `uboot_b` / modified `init_boot`
   are rejected by the secure-image check — that is why `boot_b` is used as staging.)
2. Write zeros to `splloader` and `splloader_bak` via AutoD, reset → phone lands in
   **BootROM SPRD3** (`SPRD U2S Diag`, COM port `1782:4D00`, black screen).
   Steps 1 and 2 can be done in **one AutoD session** (`autod_write_multi.py boot_b=… splloader=zeros splloader_bak=zeros`),
   as the script does — no Android reboot between them is required, and the phone goes straight to BootROM.
3. Chainload the custom SPL `spl-load-cboot-boot_b.bin` (59,908 B, DHTB hash recomputed,
   `uboot` partition-name strings replaced with `boot_b`) from BootROM SPRD3:
   `spd_dump --wait 10 --verbose 1 fdl .\spl-load-cboot-boot_b.bin 0x5000`
   → SPL loads staged `fdl2-cboot` from `boot_b` → `set_lock_status(1)` writes the unlock
   marker to `miscdata@0x2000` → screen shows `INFO: LOCK FLAG IS : UNLOCK!!!`.
4. Power cycle → still BootROM (eMMC SPL erased) → chainload the stock signed SPL
   `u-boot-spl-16k-sign.bin` (from the 12-15 backup) → stock U-Boot boots (from RAM; the eMMC
   SPL is still zeroed until step 5's AutoD restore).
5. The unlock invalidates the old userdata encryption keys (recovery reports
   `init_user0_failed` / "Need to Wipe userdata"), so Android usually lands in **Android
   Recovery** or does not reach ADB at all:
   - On this build holding **Volume Down at boot enters Android Recovery** (not fastboot);
     fastboot is reached by holding **Volume Down + Power** until `Fastboot mode`, or via
     `adb reboot bootloader` from Recovery (Recovery ADB works; a `recovery` ADB device).
   - Wipe userdata/metadata: Recovery menu `Wipe data/factory reset`, or
     `fastboot erase userdata` + `fastboot erase metadata`.
   - Because the eMMC SPL is still erased, the next reset lands in BootROM SPRD3: chainload
     the stock SPL again so fresh (wiped) Android boots from RAM.
   - Complete the setup wizard, enable Developer options → USB debugging, accept the ADB
     prompt, then restore stock `splloader`, `splloader_bak` and `boot_b` from the backup via
     AutoD (exact command in the block below) and **verify the restore**.
   - If Android is reachable on ADB right after step 4, restore the boot chain first and wipe
     via `adb reboot bootloader` → `fastboot erase userdata` / `erase metadata` instead.
   > **Do not skip the SPL verification.** The AutoD `splloader` write can fail mid-way
   > (`SerialException` / `Reset failed ... ClearCommError`). If it does, a patched/experimental
   > SPL stays in eMMC and Android boots into a ~73 s reboot loop (see section 5).
   > Retry the AutoD restore, or write `restore\splloader.bin` from rooted Android as shown in step 6.
6. Verify:

   ```powershell
   adb -s <serial> shell getprop ro.boot.flash.locked       # 0
   adb -s <serial> shell getprop ro.boot.verifiedbootstate  # orange
   ```

   Verify that the eMMC boot chain is actually stock (run from rooted Android — after section 3
   step 8 allows `adb shell su`, or check the same values with the AutoD reader / `autod_read_part.py`):

   ```powershell
   # spl_a (mmcblk0boot0), first 256 KiB — must print 735d2b7e691ac936c23223ed22fb33d0733b23170246f3032951f9d85373b34b
   adb -s <serial> shell su -c "dd if=/dev/block/mmcblk0boot0 bs=262144 count=1 2>/dev/null | sha256sum"
   # spl_b (mmcblk0boot1), first 256 KiB — must print the same hash
   adb -s <serial> shell su -c "dd if=/dev/block/mmcblk0boot1 bs=262144 count=1 2>/dev/null | sha256sum"
   # boot_b — must print 03fa529bda8595d164f27e9c0bc237480080240f8fa129dc1cb1e36580f969a8
   adb -s <serial> shell su -c "dd if=/dev/block/by-name/boot_b bs=1048576 2>/dev/null | sha256sum"
   ```

   If either SPL hash differs (or `boot_b` still starts with `DHTB` instead of `ANDROID!`), the restore
   did not take. Repair it from rooted Android (reversible; stock images are in `restore\`):

   ```powershell
   adb -s <serial> push restore\splloader.bin /data/local/tmp/spl_stock.bin
   adb -s <serial> push restore\boot_b.img   /data/local/tmp/boot_b_stock.img
   adb -s <serial> shell su -c "echo 0 > /sys/block/mmcblk0boot0/force_ro; echo 0 > /sys/block/mmcblk0boot1/force_ro; dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot0 bs=262144 count=1 conv=fsync; dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot1 bs=262144 count=1 conv=fsync; dd if=/data/local/tmp/boot_b_stock.img of=/dev/block/by-name/boot_b bs=1048576 conv=fsync; sync"
   ```

   Then re-run the three hash checks above. Reboot and confirm the phone stays up (the previous loop
   froze the kernel at ~47 s uptime).

If the phone is already unlocked (`ro.boot.flash.locked=0`, `verifiedbootstate=orange`), skip the
unlock steps above and go to section 3 — but still run the stock boot-chain checks in step 6:
a left-over patched SPL from an earlier unlock attempt causes the ~73 s reboot loop (section 5).

### Exact unlock artifacts and commands (from the 2026-12-19 session)

Paths are relative to the 2026-12-19 unlock work folder (`exploit_dev\`, `unlock_work\`,
`cve\`):

| File | Size | SHA-256 |
| --- | --- | --- |
| `exploit_dev\hash_test\fdl2-cboot-for-boot_b.bin` — padded `fdl2-cboot` staged to `boot_b` | 720,896 | `10143D0188F1FF0601F6A7581F7A910DA93BE9ACAB84C03BA91276AF7E4E6CF8` |
| `exploit_dev\spl-load-cboot-boot_b.bin` — custom SPL (loads `boot_b` via `fdl2-cboot`) | 59,908 | `9D6A03C659E0AB8C933988607703B7D569860821E815BBCB235D3B9EAE6881C5` |
| `exploit_dev\hash_test\spl-unlock-hashfixed-trim.bin` — base hash-fixed patched SPL (verify calls NOPed + DHTB SHA-256 recomputed) | 59,908 | `05C24981F597EA70D9ECCCC44A4F9BF6E4A641B7B37CFFD23ED4437A0E15C8DE` |
| `unlock_work\u-boot-spl-16k-sign.bin` — stock signed SPL (recovery chainload) | 59,908 | `46D58801EC98EC5C1EF7C856510686421006DED07A9ABF172300DA929B026A5E` |
| `cve\itel_vision_3\spd_dump.exe` + `Channel9.dll` + `Channel.ini` — use this copy | 80,896 | — |
| `cve\itel_vision_3\custom_exec_no_verify_4ee8.bin` — BootROM SPRD3 exploit helper, **must be in spd_dump's working directory** (the script runs spd_dump with CWD = `cve\itel_vision_3`); without it the exploit is skipped and FDL1 fails with `CHECK_BAUD FAIL` | 128 | `a06838f71a2e938f4abb66cd80b1ef7992640db8d939d81c093fb60b83849cd9` |
| `exploit_dev\autod_write_multi.py`, `autod_read_part.py`, `run_spd_poll.py`, `build_payloads.py` | — | — |

Exact commands as used by the old session:

```powershell
$spd = "cve\itel_vision_3\spd_dump.exe"

# 1) From booted Android: enter AutoD (wait for SPRD U2S Diag COMxx):
adb -s <serial> shell reboot autodloader
#    Stage fdl2-cboot in boot_b (verified readback):
python exploit_dev\autod_write_multi.py boot_b=exploit_dev\hash_test\fdl2-cboot-for-boot_b.bin

# 2) Zero splloader + splloader_bak via AutoD -> phone falls into BootROM SPRD3:
python -c "open(r'exploit_dev\zeros-256k.bin','wb').write(b'\0'*262144)"
python exploit_dev\autod_write_multi.py splloader=exploit_dev\zeros-256k.bin splloader_bak=exploit_dev\zeros-256k.bin

# 3) BootROM SPRD3 entry (recorded working sequence):
#    unplug USB -> hold Power 15 s -> release -> wait 3 s -> hold Volume Down only -> plug USB -> hold 3 s
#    Chainload the custom SPL (no exec_addr):
& $spd --wait 10 --verbose 1 fdl exploit_dev\spl-load-cboot-boot_b.bin 0x5000
#    (expect EXEC FDL1 / CHECK_BAUD FAIL; screen: INFO: LOCK FLAG IS : UNLOCK!!!)
#    or: python exploit_dev\run_spd_poll.py exploit_dev\spl-load-cboot-boot_b.bin

# 4) Power cycle -> BootROM again -> chainload stock SPL to recover:
& $spd --wait 30 --verbose 1 fdl unlock_work\u-boot-spl-16k-sign.bin 0x5000
#    then wipe userdata (unlock invalidated old encryption keys):
fastboot erase userdata
fastboot erase metadata
```

```powershell
# 5) Restore stock splloader, splloader_bak and boot_b via AutoD (verified readback):
adb -s <serial> shell reboot autodloader
python exploit_dev\autod_write_multi.py splloader=restore\splloader.bin splloader_bak=restore\splloader_bak.bin boot_b=restore\boot_b.img
#    If the splloader write fails/resets (Reset failed / SerialException), DO NOT boot with the
#    leftover SPL: retry the restore, or write restore\splloader.bin to mmcblk0boot0/boot1 from
#    rooted Android and check the hashes (section 2, step 6).
```

Notes:
- **Never truncate/pipe `spd_dump` output** (e.g. `| Select-Object -First`): it kills the process mid-upload and leaves
  the COM port unresponsive until a full power cycle. Redirect to a file instead.
- For the SPL chainload, `CHECK_BAUD FAIL` / `usb_send failed` is expected — the SPL is not a downloader; after ~5 s
  the phone re-enumerates (ADB or AutoD).
- **Verify the SPL/boot_b restore after step 5** (section 2, step 6). The AutoD restore is not atomic: if
  `splloader` fails mid-write, a custom/experimental SPL stays in `spl_a`/`spl_b` and the phone boot-loops
  after unlock (see section 5).

> Do **not** try to flash the modified `init_boot` with the bootloader's `fastboot`
> (or the AutoD downloader). U-Boot runs `secure_avb_verify_image()` on `init_boot`
> during the write and **panics/resets** on a modified image — the write never commits.
> The root step below uses **userspace fastboot (fastbootd)** instead, which works.

---

## 3. Root with Magisk (via userspace fastboot / fastbootd)

1. Make sure the phone is booted in Android (locked=0) and USB debugging works.

2. Install the Magisk app (optional but recommended — needed to manage root/superuser):

   ```powershell
   adb -s <serial> install -r "Magisk-v31.1.apk"
   ```

3. Reboot to **userspace fastboot (fastbootd)**:

   ```powershell
   adb -s <serial> reboot fastboot
   ```

   Wait a few seconds, then check:

   ```powershell
   fastboot devices
   fastboot -s <serial> getvar is-userspace      # must print: is-userspace: yes
   ```

4. Flash the Magisk-patched `init_boot` for the active slot:

   ```powershell
   fastboot -s <serial> getvar current-slot                # e.g. a
   fastboot -s <serial> flash init_boot_a "magisk_patched-31100_TLMS9.img"
   ```

   (Partition name is `init_boot_<slot>`; for slot `a` it is `init_boot_a`.)

   Expected output:

   ```
   Sending 'init_boot_a' (8192 KB)   OKAY
   Writing 'init_boot_a'             OKAY
   ```

5. Reboot:

   ```powershell
   fastboot -s <serial> reboot
   ```

6. Wait for Android to boot (first boot after the flash can take a minute).

7. Verify root:

   ```powershell
   adb -s <serial> shell getprop sys.boot_completed                    # 1
   adb -s <serial> shell ps -A | Select-String magisk                 # magiskd running (root)
   ```

   The Magisk app on the phone should show Magisk **v31.1 (31100)** installed.

8. Optional — allow adb shell root: **Magisk app → Settings → Superuser access → "Apps and ADB"**.
   (By default adb shell `su` requests are rejected as uid 2000.)

---

## 4. Recovery / rollback if the phone bootloops

Get to the bootloader first:

- **Battery out → battery in**, then hold **Volume Down + Power** until fastboot appears
  (U-Boot keypad mode 5 = `FASTBOOT_MODE`; Volume Up + Power = recovery).

Restore the stock slot-A boot chain from the verified backup (all must print OKAY):

```powershell
$b = "flash-readback-20261215-201226"   # your own backup folder (not included here)
fastboot -s <serial> flash init_boot_a    "$b\init_boot_a.img"
fastboot -s <serial> flash boot_a         "$b\boot_a.img"
fastboot -s <serial> flash vendor_boot_a  "$b\vendor_boot_a.img"
fastboot -s <serial> flash dtbo_a         "$b\dtbo_a.img"
fastboot -s <serial> flash vbmeta_a       "$b\vbmeta_a.img"
fastboot -s <serial> flash vbmeta_system_a    "$b\vbmeta_system_a.img"
fastboot -s <serial> flash vbmeta_system_ext_a "$b\vbmeta_system_ext_a.img"
fastboot -s <serial> flash vbmeta_vendor_a    "$b\vbmeta_vendor_a.img"
fastboot -s <serial> flash vbmeta_product_a   "$b\vbmeta_product_a.img"
fastboot -s <serial> flash vbmeta_odm_a       "$b\vbmeta_odm_a.img"
fastboot -s <serial> flash avbmeta_rs_a       "$b\avbmeta_rs_a.img"
fastboot -s <serial> reboot
```

(`dtb_a` and `dtbo_a` were also extracted to `research\restore-slot-a\` in the original backup folder.)

If the phone still shows the **~73 s reboot loop while Android is running** (kernel freezes ~47 s after kernel
start, PMIC watchdog resets ~30 s later), the slot-A boot chain is not the problem — the **eMMC boot-partition
SPL is not stock** (leftover patched/experimental SPL from the unlock work). Restore it from `restore\`:

```powershell
# Option A — from rooted Android (phone stays up long enough to run adb in the first ~40 s after boot):
adb -s <serial> push restore\splloader.bin /data/local/tmp/spl_stock.bin
adb -s <serial> push restore\boot_b.img   /data/local/tmp/boot_b_stock.img
adb -s <serial> shell su -c "echo 0 > /sys/block/mmcblk0boot0/force_ro; echo 0 > /sys/block/mmcblk0boot1/force_ro; dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot0 bs=262144 count=1 conv=fsync; dd if=/data/local/tmp/spl_stock.bin of=/dev/block/mmcblk0boot1 bs=262144 count=1 conv=fsync; dd if=/data/local/tmp/boot_b_stock.img of=/dev/block/by-name/boot_b bs=1048576 conv=fsync; sync"

# Option B — retry the AutoD restore:
#   adb -s <serial> shell reboot autodloader
#   python exploit_dev\autod_write_multi.py splloader=restore\splloader.bin splloader_bak=restore\splloader_bak.bin boot_b=restore\boot_b.img
```

Expected after restore:
- first 256 KiB of `/dev/block/mmcblk0boot0` and `/dev/block/mmcblk0boot1`: SHA-256 `735d2b7e691ac936c23223ed22fb33d0733b23170246f3032951f9d85373b34b`
- full `/dev/block/by-name/boot_b`: SHA-256 `03fa529bda8595d164f27e9c0bc237480080240f8fa129dc1cb1e36580f969a8`

The full eMMC image (`emmc-user-area.img`) is the last-resort restore source.

---

## 5. Gotchas learned on this device

- **`fastboot`/AutoD write of modified `init_boot` → U-Boot panic.** U-Boot's flash path
  calls `sprd_fb_secure_vboot_verify()` → `secure_avb_verify_image(init_boot)` and
  `panic ... secure avb verify failed!` on a modified image (USB drops, phone resets,
  write does not commit). Stock images verify fine. Boot path **does** skip verification
  when unlocked (`Device Status is unlock, skip boot image verify!`), so a patched
  `init_boot` boots once it is actually written.
- **Use fastbootd** (`adb reboot fastboot` → `is-userspace: yes`) for the Magisk
  `init_boot` flash. Do not use bootloader fastboot for it.
- **Unlock is NOT via `fastboot oem unlock`.** It returns
  `FAILED (remote: 'Unlock bootloader fail.')` on a locked phone. Neither the
  identifier-token tools (patrislav1/unisoc-unlock — wrong key), UMT, nor
  CVE-2022-38694 / FDL1 (`spd_dump exec_addr 0x4ee8`) work on this T7100 build.
  The working unlock is the custom SPL/cboot exploit in section 2:
  hash-fixed patched SPL chainloaded from BootROM → `fdl2-cboot` staged in `boot_b` →
  `set_lock_status(1)` → TrustOS SMC `0xb4000020` op `0x31` → unlock marker in
  `miscdata@0x2000`. Once unlocked, `fastboot oem unlock` says
  `Bootloader can not been unlocked repeatly.`
- The unlock marker is a 64-byte signed record at `miscdata@0x2000`
  (32-byte prefix + 16-byte tag ×2), generated by TrustOS with a chip-unique HUK key
  (cannot be computed/written offline). Locked `miscdata@0x2000` is 64 zero bytes.
- **~73 s reboot loop after the unlock work = leftover modified SPL in the eMMC boot partitions.**
  This is caused by an incomplete restore: the AutoD `splloader` write can fail mid-way
  (`Reset failed` / `SerialException: ClearCommError`) leaving a patched/experimental SPL in
  `spl_a`/`spl_b` (`/dev/block/mmcblk0boot0`/`mmcblk0boot1`), and `boot_b` can be left holding the
  staged `DHTB` exploit payload instead of the stock `ANDROID!` boot image.
  Symptoms with the modified SPL: Android boots to `sys.boot_completed=1`, then the whole kernel
  freezes at ~47.4 s after kernel start — exactly at the first Unisoc watchdog/native_hang_monitor
  timer event (logcat: `UnisocWatchdogImpl sendMessage:0` + `UNISOCWATCHDOG_MESSAGE_TIMER30 trigger`;
  kernel: `systemserver cmd2 , get para: ( 100)`). The PMIC watchdog resets the SoC ~30 s later, so the
  phone reboots every ~73 s (`persist.sys.boot.reason.history` = `reboot` every ~73 s).
  A physical repower (battery out/in) does **not** fix this — the modified SPL is on eMMC.
  **Fix:** restore `restore\splloader.bin` (SHA-256 `735d2b7e…`) to both `mmcblk0boot0` and
  `mmcblk0boot1`, and `restore\boot_b.img` to `boot_b` (commands and hash checks in section 2 step 6
  and section 4). After the stock SPL is back, the same `UNISOCWATCHDOG_MESSAGE_TIMER30` event fires
  every 30 s without any freeze and the phone runs stably (root/Magisk is unaffected).
  Modified SPL signature (for diagnosis): first 256 KiB of `mmcblk0boot0` differs from stock in
  code regions around `0xa048..0xa3a3` and `0xdd00..0xdd2b` (same patch layout as the experimental
  `spl-emmc-force-*` builds). Stock SPL header starts with `DHTB 01 00 00 00 3d 67 67 9a …`.
- `Vol Down + Power` at power-on = bootloader **fastboot** (U-Boot mode 5);
  `Vol Up + Power` = **recovery** (mode 4). `adb reboot autodloader` enters the U-Boot
  AutoD downloader (SPRD4:AutoD, COM port `1782:4D00`).
- `adb devices` may also show another phone over wireless ADB — always use
  `-s <serial>` for the Note 22.
- After unlock, `verifiedbootstate` = `orange` is expected.

---

## 6. One-shot script equivalent

```powershell
python ulefone_note22_unlock_root.py --status   # model check + lock/root/boot-chain state
python ulefone_note22_unlock_root.py            # backup -> unlock (if locked) -> root (interactive)
python ulefone_note22_unlock_root.py --skip-backup   # root (or re-run) without the backup
python ulefone_note22_unlock_root.py --repair-boot-chain   # restore stock SPL + boot_b from rooted Android
```

The default run first performs the **full AutoD backup** (GPT + critical partitions + full
31 GiB `emmc-user-area.img` + `splloader`, with `backup-manifest.json` SHA-256 list) to
`.\ulefone-note22-backup-<timestamp>\`.

If the phone is **locked**, the script then runs the section 2 unlock chain interactively:
AutoD stages `fdl2-cboot` in `boot_b` (verified readback), AutoD erases `splloader` +
`splloader_bak`, the script prints the physical BootROM SPRD3 sequence (unplug USB → hold
Power ~15 s → release → wait ~3 s → hold Volume Down + plug USB → hold ~3 s) and runs
`spd_dump` to chainload `spl-load-cboot-boot_b.bin` (you confirm the screen shows
`INFO: LOCK FLAG IS : UNLOCK!!!`), then chainloads `u-boot-spl-16k-sign.bin`, wipes
`userdata`/`metadata` via fastboot and restores stock `splloader`/`splloader_bak`/`boot_b`
via AutoD (readback-verified). Logs: `.\ulefone-note22-unlock-logs-<timestamp>\`.
Because unlocking wipes userdata, the script stops there: complete the Android setup wizard,
enable Developer options → USB debugging, accept the ADB prompt, then re-run with
`--skip-backup` to flash Magisk via fastbootd.

If the phone is already unlocked, the script flashes the Magisk image through fastbootd and
verifies the stock boot chain (`spl_a`/`spl_b` first 256 KiB, `boot_b`; needs `adb shell su`).
`--repair-boot-chain` writes `restore\splloader.bin` to both boot partitions and
`restore\boot_b.img` to `boot_b` from rooted Android and re-verifies (fixes the ~73 s loop).

Flags: `--serial`, `--image`, `--apk`, `--yes` (skip the `Type UNLOCK` data-wipe
confirmation; physical prompts remain), `--force` (allow other firmware build), `--adb`,
`--fastboot`, `--backup-dir PATH`, `--skip-backup`, `--no-full-backup`, `--backup-only`,
`--repair-boot-chain`.
