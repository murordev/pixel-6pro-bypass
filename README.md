# Google Pixel 6 Pro (Verizon / carrier-locked) bootloader unlock via GSC Dauntless rescue

**Status: verified on a live device on December 21, 2026.**

**Author:** [@murordev](https://t.me/murordev) · **Telegram:** [t.me/murordev](https://t.me/murordev)

Device after the procedure:

- **Google Pixel 6 Pro (`raven`), `G8V0U`** (US mmWave / Verizon)
- Android 17, build `CP3A.261005.002.A1`
- Bootloader `slider-17.0-15681480`
- GSC (Titan M2): `Google Dauntless D2 (evt)`, RO `0.1.114/b83a1ea7`, RW `0.3.2/nugget_v0.0.ab15203921-02e2916-r` (2026-04-14)
- Initial state: `unlocked: no`, `get_unlock_ability: 0`, `GSC AVB: Bootloader state 1, Production state 1, Lock[0..3] = 1, 1, 1, 0`
- Result: `unlocked: yes`, `get_unlock_ability: 1`, `GSC AVB: Production state 0, Lock[0..3] = 0, 0, 0, 0`, `RW_A: ok`, `RW_B: Error`

> ⚠️ **WARNING. THIS PROCEDURE IS IRREVERSIBLE.**
>
> - **All data is erased**: `NUKE_FROM_ORBIT` destroys the GSC user secrets and the slot A persistent area, the rescue then wipes the slot B persistent area, and `fastboot -w` erases `userdata`/`metadata`. Data recovery is impossible.
> - **DO NOT RUN `fastboot flashing lock` AFTER THIS.** With `Production state: 0` and a reset AVB state, relocking can brick the phone. There is no way back.
> - `RW_B` stays in the `Error` state after the procedure (slot B was wiped). This is normal: the phone boots from `RW_A`.
> - The method does not break cryptography; it abuses logic: the GSC rescue loader allows writes to arbitrary flash addresses, and the AVB migration recreates an empty/zeroed state as all zeroes (`carrier=0`, `device=0`, `boot=0`, `production=0`).
> - Use it only on your own device. The method was verified on one unit with **EVT** GSC firmware. It should work similarly on retail firmware (`d3m2.ec.bin`), but that was not tested.

---

## How it works (short version)

On the Pixel 6 Pro, the carrier lock and OEM unlock are enforced by the **GSC (Titan M2 / Dauntless)**, not by Android. The AVB state is stored in the GSC **SFS** persistent flash:

```text
GSC flash, 1 MiB (0x100000):
  0x00000 .. 0x17000   RO_A
  0x20000 .. 0x60000   RW_A   (header at 0x20000, rw_length at 0x20328)
  0x60000 .. 0x80000   SFS slot A  (persistent state)
  0x80000 .. 0x97000   RO_B
  0xa0000 .. 0xe0000   RW_B
  0xe0000 .. 0x100000  SFS slot B  (backup persistent state)
```

The GSC AVB state has four locks: `Lock[0]` — carrier, `Lock[1]` — device/OEM unlocking, `Lock[2]` — bootloader, `Lock[3]` — owner. While `Production state = 1`, the bootloader refuses to change locks in production mode (`oem gsc avb lock ...` returns `command (lock) write is not allowed in prod mode`).

The bypass follows the same idea as the Pixel 3 XL / Pixel 4 Citadel research, adapted to Dauntless:

1. **Temporary root** via CVE-2026-98260 (MuraByte / timer exploit).
2. **`citadel_updater --erase=0xc05fefee`** — the `NUKE_FROM_ORBIT` command (Nugget app, cmd 5, magic `0xC05FEFEE`) erases the slot A SFS and user secrets.
3. **`fastboot stage` + `fastboot oem gsc rescue`** with a modified `.rec`:
   - the official frames write a valid `RW_A` from the matching `evt.ec.bin`;
   - extra zero frames wipe the slot B SFS (`0xe0000..0xff800`).
4. On the next state load/init, the AVB migration finds no valid state in either slot A or slot B and recreates it from zeroes: `Production state = 0`, `Lock[0..3] = 0`.
5. The bootloader allows unlocking: `get_unlock_ability: 1`, `unlocked: yes`. In our run `fastboot flashing unlock` already returned `device already unlocked`.

For the full research log and findings, see [`docs/METHOD.md`](docs/METHOD.md).

---

## Requirements

- Pixel 6 Pro `raven` (verified on `G8V0U` with a Verizon lock). Any carrier-locked Pixel 6/6 Pro with GSC Dauntless should be applicable in theory, but only this unit was tested.
- USB cable and a computer with `adb` and `fastboot` (platform-tools; `fastboot stage` support is required).
- Python 3 (the scripts use only the standard library).
- **Temporary root on Android** (in our case the MuraByte app, CVE-2026-98260; any other temporary root that gives `su` uid 0 will do).
- About 10 minutes and willingness to lose all data.
- The official `evt.ec.bin` / `d3m2.ec.bin` / `proto11.ec.bin` from `/vendor/firmware/dauntless/` (pull it from the phone with root or extract it from the matching factory image). **The firmware must match what the GSC is actually running.**

---

## Step 0. Check the device and initial state (read-only)

```bash
adb devices
adb shell getprop ro.product.device       # raven
adb shell getprop ro.build.display.id     # CP3A.261005.002.A1 (example)
adb shell getprop ro.boot.flash.locked    # 1 (locked)
adb shell 'su -c id'                      # uid=0(root) ... context=u:r:ksu:s0

adb reboot bootloader
fastboot devices

fastboot getvar unlocked                  # unlocked: no
fastboot getvar current-slot              # b (ours was b)
fastboot flashing get_unlock_ability      # get_unlock_ability: 0

fastboot oem gsc version
fastboot oem gsc avb state
fastboot oem gsc header RW_A
```

Example output from our device:

```text
(bootloader) 0.3.2/nugget_v0.0.ab15203921-02e2916-r 2026-04-14 19:57:17 ...
(bootloader) Chip:    Google Dauntless D2 (evt)
(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    0.3.2/nugget_v0.0.ab14866175-df247c2-r ok

(bootloader) GSC AVB state:
(bootloader) Version:        : 1
(bootloader) Bootloader state: 1
(bootloader) Production state: 1
(bootloader) Number of locks : 4
(bootloader)  Lock[0]: 1
(bootloader)  Lock[1]: 1
(bootloader)  Lock[2]: 1
(bootloader)  Lock[3]: 0
```

> The naive fastboot attempt:
> ```bash
> fastboot oem gsc avb lock 0 0
> # FAILED (remote: 'command (lock) write is not allowed in prod mode')
> ```
> This is expected and does not work. The Android HAL `oem_lock` (`isOemUnlockAllowedByCarrier = false`) and the `frp` byte trick do not work either — the carrier lock lives in the GSC.

Return to Android: `fastboot reboot`.

---

## Step 1. Prepare the rescue image

### 1.1. Pull the GSC firmware from the phone

```bash
adb exec-out 'su -c "cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
# or d3m2.ec.bin / proto11.ec.bin — but only the one that matches the running firmware!
```

If `su` cannot read the file because of SELinux, switch the shell context before running (as in the Pixel 3 XL research):

```bash
adb shell 'su -c "echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current; cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
```

### 1.2. Identify the firmware variant and verify it matches

```bash
python3 scripts/inspect_ec.py evt.ec.bin
```

Example for our `evt.ec.bin`:

```text
RO_A @ 0x00000: magic=0xfffffffd version=1.114 timestamp=0x6787e46b rw_length=0x17000 flash_offset=0x80000
RW_A @ 0x20000: magic=0xfffffffd version=3.2 timestamp=0x69df21fe rw_length=0x40000 flash_offset=0xa0000 hash=nugget_v0.0.ab15203921-02e2916-r
RO_B @ 0x80000: magic=0xfffffffd version=1.114 timestamp=0x6787e46b rw_length=0x17000 flash_offset=0x100000
RW_B @ 0xa0000: magic=0xfffffffd version=3.2 timestamp=0x69df21fe rw_length=0x40000 flash_offset=0x120000 hash=nugget_v0.0.ab15203921-02e2916-r
```

Compare with `fastboot oem gsc version`:

- `Chip: Google Dauntless D2 (evt)`, RW `0.3.2/nugget_v0.0.ab15203921-02e2916-r`, RO_A `0.1.114` → this is **`evt.ec.bin`** (RO 1.114 / RW 3.2).
- The retail `d3m2.ec.bin` on our device has RO `2.114` / RW `2.2` — **do not use it on an EVT chip**.
- If your device is retail, use `d3m2.ec.bin` and verify the versions the same way.

### 1.3. Build the modified `.rec`

```bash
# official rescue (RW_A only, 267 frames for evt.ec.bin)
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_official.rec

# working exploit rescue: RW_A + zero frames over the entire slot B SFS
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800

# verify frame hashes and offsets
python3 scripts/verify_dauntless_rec.py evt_zero_sfsb.rec
```

Expected output:

```text
frames=399 size=421344 first=(0x0, 0x20000) last=(0x8000018e, 0xff788)
zero-payload range: 0xe0000..0xff800
OK
```

What the script does:

- reads `rw_length` from the `RW_A` header (file offset `0x20000`, field `+0x328`; `0x40000` for `evt.ec.bin`);
- splits `RW_A` into 984-byte (`0x3d8`) frames and pads the last frame with `0xFF`;
- appends zero frames covering `0xe0000..0xff800` (132 frames; the final frame has 120 zero bytes and is padded with `0xFF` to the frame end at `0xffb60`, staying inside `0x100000`);
- builds Dauntless `.rec` frames (1056 bytes: `SHA256(seq||offset||payload)` + `seq` + `offset` + `payload` + `ack_hash` with `0x00`→`0x01`).

> Why wipe the whole slot B SFS instead of only the AVB record? In the first attempt we zeroed `0xe0800..0xe1b38` (by analogy with `0x70800..0x71b38` on Citadel) — the rescue succeeded, but `Production state` stayed `1`. Only wiping the whole slot B SFS worked. Details are in `docs/METHOD.md`.

---

## Step 2. Erase the slot A persistent state (temporary root required)

The phone must be booted into Android with a working `su`.

```bash
adb shell 'su -c "/vendor/bin/hw/citadel_updater --erase=0xc05fefee"'
```

Expected output:

```text
Citadel erase and reboot requested
```

This sends the GSC `NUGGET_PARAM_NUKE_FROM_ORBIT (5)` command with the confirmation magic `0xC05FEFEE`. It erases the slot A SFS and the user secrets. **Data and encryption keys are lost after this.**

If adb is still alive, go straight to fastboot:

```bash
adb reboot bootloader
```

If adb is gone or Android does not boot, hold **Power + Volume Down** to enter fastboot.

---

## Step 3. Run the GSC rescue with zero frames

In fastboot:

```bash
fastboot devices

fastboot oem gsc version
fastboot oem gsc avb state

fastboot stage evt_zero_sfsb.rec
fastboot oem gsc rescue
```

Expected rescue output:

```text
(bootloader) WARNING: Recommend to wipe userdata by fastboot -w after GSC rescue complete!
OKAY [ ~5-7s]
Finished.
```

Verify the state immediately:

```bash
fastboot oem gsc avb state
fastboot oem gsc version
fastboot flashing get_unlock_ability
fastboot getvar unlocked
```

Key successful output from our run:

```text
(bootloader) GSC AVB state:
(bootloader) Version:        : 1
(bootloader) Bootloader state: 0
(bootloader) Production state: 0
(bootloader) Number of locks : 4
(bootloader)  Lock[0]: 0
(bootloader)  Lock[1]: 0
(bootloader)  Lock[2]: 0
(bootloader)  Lock[3]: 0

(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    Error

(bootloader) get_unlock_ability: 1
unlocked: yes
```

In our run `fastboot flashing unlock` already returned:

```text
(bootloader) device already unlocked
OKAY
```

If `unlocked: no` but `get_unlock_ability: 1`, run `fastboot flashing unlock` and confirm on screen with the buttons (Volume + Power). That also wipes data.

`Bootloader state: 0` right after rescue is temporary; after a reboot it becomes `1`, while `Production state: 0` and `Lock[0..3]: 0` persist and `unlocked` stays `yes`.

---

## Step 4. Wipe userdata and boot

```bash
fastboot -w
fastboot reboot
```

In our run `fastboot -w` printed `File system type raw not supported` warnings for `userdata`/`metadata`, but still erased them; the phone booted into the Android first-boot setup wizard.

After boot:

- `adb` will show `unauthorized` because the old ADB keys lived in the erased data. Re-enable Developer options → USB debugging and authorize the key again.
- Verify that the bootloader is unlocked:
  - in fastboot: `fastboot getvar unlocked` → `unlocked: yes`;
  - in Android (after authorizing adb): `getprop ro.boot.flash.locked` → `0`, `getprop ro.boot.verifiedbootstate` → `orange` (expected values for an unlocked bootloader).
- `RW_B: Error` remains; it does not prevent booting. If you want to restore slot B, do it only with the official firmware/full GSC image matching your chip, and never touch `fastboot flashing lock`.

---

## Recovery / troubleshooting

- **Official rescue** (restores `RW_A`, but does not relock and does not restore `Production state=1`):
  ```bash
  fastboot stage evt_official.rec
  fastboot oem gsc rescue
  ```
- **If Android does not boot after `NUKE_FROM_ORBIT`**: hold Power + Volume Down → fastboot, then continue from Step 3.
- **If the AVB state is still `Production state: 1` after rescue**: the zero frames did not hit the slot B AVB record. Rebuild the `.rec` with the whole slot B SFS zeroed (`--zero 0xe0000:0x1f800`) and run rescue again.
- **If the phone does not boot after `fastboot -w`**: the bootloader is already unlocked (`unlocked: yes`), so you can flash the official factory image for `raven` with `flash-all.sh` from the matching factory zip. **Never run `flash-all` with `--lock`/`fastboot flashing lock`.**
- **Do not use `d3m2.ec.bin` on an EVT chip or vice versa** — verify versions with `fastboot oem gsc version` and `scripts/inspect_ec.py`.

---

## Repository layout

```text
README.md                          this guide
docs/METHOD.md                     how we found it: sources, reverse engineering, experiments
scripts/build_dauntless_rec.py     build a Dauntless .rec (official or with zero frames)
scripts/inspect_ec.py              parse RO/RW headers in <flavor>.ec.bin
scripts/verify_dauntless_rec.py    verify .rec frames/hashes and print zero ranges
```

`recon/` and `out/` contain local working dumps and generated `.rec` files — they are excluded from git (`.gitignore`) because they include firmware/device dumps.

---

## Credits and references

- [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock) — Pixel 3 XL Verizon: Citadel AVB-state rescue + GhostLock (the same idea for Citadel).
- [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock) — Pixel 4 Verizon: `NUKE_FROM_ORBIT` + zero frames into the slot B AVB state.
- [Recovering a Titan — helluvaOS Red Winter Hunt Unit](https://rwhu.helluvaos.com/posts/perlica) — Dauntless `.rec` frame format, `oem gsc` flow, `make-rec`.
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore) — Titan M2/Dauntless layout and GSC firmware documentation.
- AOSP `platform/external/nos/host/generic` — `flash_layout.h`, `app_nugget.h` (`NUKE_FROM_ORBIT`, `ERASE_CONFIRMATION`), `hals/avb.h`.
- [Quarkslab Titan M research](https://github.com/quarkslab/titanm) — `bin2rec`, Citadel rescue protocol.
- XDA: Pixel bootloader `oem gsc` command list.

## License

MIT (scripts and documentation). Use on your own device; the authors are not responsible for bricks or lost data.
