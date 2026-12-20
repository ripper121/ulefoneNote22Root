Ulefone Note 22 - unlock + root kit
===================================

Self-contained files needed to unlock the bootloader and root a Ulefone Note 22
(GQ3295RW1 / GQ3295-RW1_EEA_V14). Read ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md first.

Contents
--------
ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md   full manual (model check, backup, unlock, root, recovery)
ulefone_note22_unlock_root.py          automated helper: model check, AutoD backup, fastbootd root
magisk_patched-31100_TLMS9.img         Magisk v31.1 patched init_boot for V14 (root)
Magisk-v31.1.apk                       Magisk app

exploit_dev\                           AutoD helpers + unlock payloads
  autod_write_multi.py                 write partition(s) via SPRD4:AutoD with readback verify
  autod_read_part.py                   read a partition via AutoD
  run_spd_poll.py                      run spd_dump fdl and log the COM port timeline
  probe_download.py / readback_autod.py  AutoD protocol helpers (imported by the scripts above)
  spl-load-cboot-boot_b.bin            custom hash-fixed SPL (loads the staged cboot from boot_b)
  hash_test\fdl2-cboot-for-boot_b.bin  padded fdl2-cboot staged to boot_b via AutoD
  hash_test\spl-unlock-hashfixed-trim.bin  base hash-fixed patched SPL
unlock_work\u-boot-spl-16k-sign.bin    stock signed SPL (recovery chainload from BootROM)
cve\itel_vision_3\spd_dump.exe (+ Channel9.dll, Channel.ini)  BootROM fdl loader tool
cve\itel_vision_3\custom_exec_no_verify_4ee8.bin  BootROM SPRD3 exploit helper (must be in spd_dump CWD)
restore\                               stock restore images for AutoD (splloader, splloader_bak, boot_b)

Notes
-----
- The bootloader is NOT unlocked with 'fastboot oem unlock' (it returns 'Unlock bootloader fail.').
  Unlock is the custom SPL/cboot exploit chain described in section 2 of the manual.
  The script runs that chain interactively on a locked phone: AutoD stages fdl2-cboot into
  boot_b and zeroes splloader/splloader_bak, spd_dump chainloads the custom SPL and then the
  stock SPL from BootROM (physical USB/power key steps are prompted), userdata/metadata are
  wiped, and stock splloader/splloader_bak/boot_b are restored via AutoD with readback verify.
  Unlock wipes all data; after it the script stops - finish the Android setup, re-enable USB
  debugging and re-run with --skip-backup to root.
  After the first stock-SPL chainload Android usually lands in Recovery ("Can't load Android
  system / Need to Wipe userdata", init_user0_failed): on this build holding Volume Down at
  boot enters Recovery (fastboot = Volume Down + Power or 'adb reboot bootloader' from
  Recovery). Do 'Wipe data/factory reset'; the eMMC SPL is still erased, so the script then
  chainloads the stock SPL from BootROM a second time so fresh Android boots.
- ALWAYS restore and hash-verify stock splloader/splloader_bak and boot_b after the unlock (manual
  section 2 step 6). If the AutoD splloader write fails mid-way, a modified SPL stays in
  mmcblk0boot0/boot1 and Android boots into a ~73 s reboot loop (kernel freeze at ~47 s uptime).
  Fix: write restore\splloader.bin to both mmcblk0boot0/mmcblk0boot1 (shasum 735d2b7e...) and
  restore\boot_b.img to boot_b (sha256 03fa529b...). Symptom details in manual section 5.
  The script checks the boot chain in --status (needs adb shell su) and repairs it with:
    python ulefone_note22_unlock_root.py --repair-boot-chain
- Run the commands from this folder. The full eMMC backup (flash-readback-20261215-201226) and the
  research folder (~30 GB) are not included in this repo.
- Requires: adb/fastboot on PATH, Python 3 with pyserial.
- The script's default image/APK are picked up from this folder; the tool finds adb/fastboot via
  PATH or the Android SDK platform-tools directory.
