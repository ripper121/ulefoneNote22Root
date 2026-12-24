# Ulefone Note 22 EEA V14

Run from this directory with Python 3.10+ and Android SDK Platform-Tools. Connect the unlocked phone by USB, authorize debugging, and back up your data before flashing. Keep the cable attached until Android boots.

- Run `python root.py` for read-only checks. Use `--serial SERIAL` to select one phone.
- Run `python root.py --serial SERIAL --root` and confirm the displayed phone. The script patches the included stock image on the phone and writes only the active init_boot partition using fastbootd.
- Unlock Android, open Magisk, accept additional setup if prompted, and wait for its reboot before pressing Enter in the terminal.
- Run `python root.py --serial SERIAL --verify` and allow Shell once to check for uid=0.
- To restore the stock active init_boot from a working Android system, run `python root.py --serial SERIAL --restore`. This leaves the app and its data in place.

## Interrupted flash

If the write is uncertain, stay in fastbootd. Check `fastboot -s SERIAL getvar is-userspace` returns yes and `fastboot -s SERIAL getvar current-slot` agrees with the partition printed by this run. Only for the same verified phone and build, restore with `fastboot -s SERIAL flash init_boot_a stock-init_boot_a.img` for slot a. For slot b change the partition to init_boot_b and keep the same file. The stock images from both slots have identical hashes. Reboot with `fastboot -s SERIAL reboot` only after a confirmed successful write. Stop if the serial, build or slot is uncertain.

The bundled image is for GQ3295-RW1_EEA_V14 build 61008. It is a reference stock image, not a backup of custom modifications on the target. Magisk 31.1 comes from https://github.com/topjohnwu/Magisk/releases/tag/v31.1.
