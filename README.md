# ulefoneNote22Root

Bootloader unlock + Magisk root kit for the **Ulefone Note 22** (Unisoc SC9863A / T7100;
device `GQ3295RW1`, tested firmware `GQ3295-RW1_EEA_V14`, Android 16 / API 36).

## Documentation

- **`manual.md`** — how to use the automated script `ulefone_note22_unlock_root.py`
  (all options, example commands, troubleshooting).
- **`ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md`** — full manual: model check, backup,
  the custom SPL/cboot bootloader unlock, Magisk root, recovery/rollback.
- `README.txt` — short contents list of this kit.

## Contents

| Path | What it is |
| --- | --- |
| `ulefone_note22_unlock_root.py` | Automated helper: model check, AutoD backup, Magisk root via fastbootd |
| `manual.md` | Script usage manual (options, examples, troubleshooting) |
| `ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md` | Full unlock + root manual |
| `magisk_patched-31100_TLMS9.img` | Magisk v31.1 patched `init_boot` for V14 |
| `Magisk-v31.1.apk` | Magisk app |
| `exploit_dev/` | AutoD helper scripts + unlock payloads (custom hash-fixed SPL, staged `fdl2-cboot`) |
| `unlock_work/u-boot-spl-16k-sign.bin` | Stock signed SPL for BootROM recovery chainload |
| `cve/itel_vision_3/` | `spd_dump.exe`, `Channel9.dll`, `Channel.ini` + `custom_exec_no_verify_4ee8.bin` (BootROM SPRD3 exploit helper — must be in spd_dump's working directory; the script runs it there) |
| `restore/` | Stock `splloader.bin`, `splloader_bak.bin`, `boot_b.img` — **must be restored and hash-verified after the unlock** (a failed SPL restore leaves a modified SPL in eMMC that causes a ~73 s reboot loop; see manual section 2 step 6 and section 5) |

## Quick start

1. Read section 2 of `ULEFONE_NOTE22_MANUAL_UNLOCK_ROOT.md`.
   The Note 22 bootloader is **not** unlocked with `fastboot oem unlock` (it returns
   `Unlock bootloader fail.`) — it is unlocked with the custom SPL/cboot exploit chain.
2. Connect the phone (USB debugging on) and run:

   ```powershell
   python ulefone_note22_unlock_root.py --status
   python ulefone_note22_unlock_root.py
   ```

   On a **locked** phone the script performs the unlock chain interactively: AutoD stages
   `fdl2-cboot` in `boot_b`, erases the eMMC SPL, then asks you for the physical BootROM SPRD3
   steps (unplug USB → hold Power ~15 s → release → wait ~3 s → hold Volume Down + plug USB →
   hold ~3 s) and runs `spd_dump` to chainload the custom SPL (confirm `INFO: LOCK FLAG IS :
   UNLOCK!!!`) and then the stock SPL; it wipes `userdata`/`metadata` and restores stock
   `splloader`/`splloader_bak`/`boot_b` via AutoD. Unlocking erases all user data; the script
   stops after the unlock — complete the Android setup wizard, re-enable USB debugging and run
   `python ulefone_note22_unlock_root.py --skip-backup` to root with Magisk via fastbootd.
   An already-unlocked phone goes straight to the Magisk root step.

   `--status` (and the post-root check) verifies that the eMMC boot chain is stock (`spl_a`/`spl_b`,
   `boot_b`) when `adb shell su` is available. If it reports a mismatch, or the phone reboots every
   ~73 s while Android runs, restore the stock boot chain from rooted Android:

   ```powershell
   python ulefone_note22_unlock_root.py --repair-boot-chain
   ```

3. Flags, examples and troubleshooting: see **`manual.md`**.

## How it works (short)

- **Unlock** — a hash-fixed patched SPL (DHTB SHA-256 recomputed) is chainloaded from
  BootROM SPRD3 via `spd_dump fdl <spl> 0x5000`; it loads `fdl2-cboot` staged in `boot_b`;
  `set_lock_status(1)` calls TrustOS SMC `0xb4000020` op `0x31` and writes the unlock marker
  to `miscdata@0x2000`.
- **Root** — the Magisk-patched `init_boot` is flashed via **userspace fastboot (fastbootd)**:
  `adb reboot fastboot` → `fastboot flash init_boot_a magisk_patched-31100_TLMS9.img`.
  (The bootloader's own flash path runs `secure_avb_verify_image()` and panics on a modified
  `init_boot`, so bootloader fastboot/AutoD writes are not used for it.)

## Requirements

- Windows PC with Python 3 + **pyserial** (`pip install pyserial`).
- `adb` and `fastboot` (Android SDK platform-tools) on `PATH`, or pass `--adb` / `--fastboot`.
- A Ulefone Note 22 `GQ3295RW1` on build `GQ3295-RW1_EEA_V14` (the script aborts on other
  models/firmware).
- USB debugging enabled on the phone. **Unlocking wipes all user data.**

## Not included

The full eMMC backup (`flash-readback-20261215-201226/`, ~30 GB) and the `research/` folder
are not part of this repository.

## Credits / third-party

- Magisk by topjohnwu (GPL-3.0) — `Magisk-v31.1.apk`
- `spd_dump.exe` / spreadtrum_flash by TomKing062 / ilyakurdyukov; CVE-2022-38694 unlock
  research by TomKing062 (https://github.com/TomKing062/CVE-2022-38694_unlock_bootloader)
- Itel Vision 3 SC9863A package artifacts (`fdl2-cboot`, base spl-unlock etc.)
- Device partition dumps from the author's own Note 22

## Disclaimer

**Use at your own risk.** Everything here is provided "as is", without warranty of any kind.
The authors are **not liable** for defective or bricked phones, boot loops, lost data, voided
warranties, or any other direct or indirect damage arising from the use of these materials.
Only use it on a device you own and only where unlocking is permitted.
See [DISCLAIMER.md](DISCLAIMER.md) for the full disclaimer.

## License

GPL-3.0 — see `LICENSE`. Third-party components remain under their own licenses.
