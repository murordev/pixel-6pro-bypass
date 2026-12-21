# How we found it: from Citadel research to unlocking a Pixel 6 Pro on Titan M2 / Dauntless

This is the research log and technical explanation behind the method in [`../README.md`](../README.md).
Everything was verified on one device: Google Pixel 6 Pro `raven` (`G8V0U`, Verizon), Android 17
`CP3A.261005.002.A1`, bootloader `slider-17.0-15681480`, GSC `Google Dauntless D2 (evt)`.

**Author:** [@murordev](https://t.me/murordev) · **Telegram:** [t.me/murordev](https://t.me/murordev)

---

## 1. Starting point: proven methods for Pixel 3 XL and Pixel 4

Two writeups for carrier-locked Pixels on **Citadel (Titan M)** were provided as prior art:

1. [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock)
2. [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock)

Both used the same chain:

- temporary root (GhostLock/CVE-2026-43499 on Pixel 3 XL, CVE-2023-33107 on Pixel 4);
- the Nugget `NUKE_FROM_ORBIT` command (`cmd 5`, magic `0xC05FEFEE`) through
  `citadel_updater --erase=0xc05fefee`, which erases the SFS slot A and user secrets;
- a modified `.rec` with zero frames over **slot B AVB state** in SFS
  (on Pixel 4 that was `0x70800..0x71b38`), sent through
  `fastboot stage ...` + `fastboot oem citadel rescue`;
- on the next AVB initialization, the migration sees an empty slot A and a zeroed slot B
  and rebuilds the state from all zeroes: `carrier=0`, `device=0`, `boot=0`, `production=0`;
- `fastboot flashing unlock` becomes allowed.

The key point: the Citadel method does not break signatures. It abuses the **rescue loader's
logic** (it writes frames at arbitrary flash addresses instead of limiting itself to `RW_A`)
and the **AVB-state migration**.

---

## 2. What the Pixel 6 Pro turned out to be

### 2.1. It is not Citadel — it is GSC Dauntless (Titan M2)

Initial read-only reconnaissance on the connected `raven`:

```text
ro.product.device = raven
ro.strongbox.model = Titan-M2
ro.boot.flash.locked = 1
ro.boot.verifiedbootstate = green

/dev/gsc0                       (not /dev/citadel*)
/vendor/bin/hw/android.hardware.oemlock-service.citadel
/vendor/bin/hw/citadeld
/vendor/firmware/dauntless/{d3m2,evt,proto11}.ec.bin   (1 MiB each)
vendor.nos.citadel.version = 0.1.114/b83a1ea7 0.3.2/nugget_v0.0.ab15203921-02e2916-r evt
```

Strings from the `abl_a` bootloader partition showed that the fastboot commands are also
different — "gsc" instead of "citadel":

```text
INFO oem gsc rescue
INFO oem gsc avb state
INFO oem gsc avb lock <index> [val]
INFO oem gsc avb rb <slot> [val]
INFO oem gsc header [sec]
INFO oem gsc version
GSC rescue %zu bytes
failed to rescue GSC %d
Error: Rescue image size %zu is not multiple of frame size %zu
```

The Android `oemlock` service uses `android.hardware.oemlock.IOemLock/default`
(implementation `android.hardware.oemlock-impl.nos.so`, `nos_app_avb.so`, talking to GSC via
`SetDeviceLockRequest` / `CarrierUnlockRequest`). Reading the state through binder as root:

```text
isOemUnlockAllowedByCarrier = false
isOemUnlockAllowedByDevice  = false
isOemUnlockAllowed          = false
getLockName                 = "10.0.1"
```

So the Android framework and HAL inherit the carrier lock from GSC, not from
`persist`/`frp`. This matches the known Titan M research.

### 2.2. Fastboot state before any changes

```text
unlocked: no
current-slot: b
get_unlock_ability: 0

GSC AVB state:
  Version:        1
  Bootloader state: 1
  Production state: 1
  Number of locks: 4
    Lock[0]: 1
    Lock[1]: 1
    Lock[2]: 1
    Lock[3]: 0
```

`Lock[0]` is carrier, `Lock[1]` is device/OEM unlocking, `Lock[2]` is bootloader,
`Lock[3]` is owner/custom key. `Production state: 1` means production mode.

### 2.3. The first (failed) attempt — clearing a lock from fastboot

Since there is an `oem gsc avb lock <index> [val]` command, the obvious idea was to write
`Lock[0] = 0`:

```bash
fastboot oem gsc avb lock 0 0
# FAILED (remote: 'command (lock) write is not allowed in prod mode')
```

The bootloader/GSC forbids changing locks in production mode. Dead end, but a useful
confirmation: the AVB state has to be reset, just like in the Citadel methods.

---

## 3. Studying the Dauntless protocol

### 3.1. Sources

- [Recovering a Titan — helluvaOS Red Winter Hunt Unit](https://rwhu.helluvaos.com/posts/perlica)
  — Dauntless `.rec` and `oem gsc` flow:
  - 1056-byte frame (`0x420`):
    - `0x000..0x01f`: `SHA256(sequence_le32 || offset_le32 || payload[984])`
    - `0x020..0x023`: `sequence` (LE, bit 31 = final frame)
    - `0x024..0x027`: `flash_offset` (LE)
    - `0x028..0x3ff`: 984-byte payload
    - `0x400..0x41f`: `SHA256(frame_hash || sequence || offset || payload)`
      with every `0x00` byte replaced by `0x01`;
  - `flash_offset` specifies the flash offset directly (frames do not have to be
    contiguous);
  - `make-rec` for Dauntless builds frames from the full `.ec.bin`.
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore)
  (`docs/titan-flash-layout.md`, `docs/titan-gsc-firmware-stages.md`):
  - Dauntless flash is 1 MiB with an A/B layout:
    `RO_A 0x00000`, `RW_A 0x20000`, `RO_B 0x80000`, `RW_B 0xa0000`;
  - `d3m2.ec.bin` is retail, `evt.ec.bin` is EVT (RO major 1, RW 0.3.2),
    `proto11.ec.bin` is proto;
  - the `.ec.bin` image contains all four images.
- AOSP `platform/external/nos/host/generic`:
  - `nugget/include/flash_layout.h` — `DAUNTLESS_FLASH_SIZE = 1 MiB`,
    `DAUNTLESS_FLASH_BASE = 0x80000`;
  - `nugget/include/app_nugget.h` — `NUGGET_PARAM_NUKE_FROM_ORBIT = 0x0005`,
    `ERASE_CONFIRMATION = 0xc05fefee`;
  - `nugget/include/hals/avb.h` — GSC AVB app commands.
- The XDA list of Pixel bootloader oem commands confirmed `oem gsc avb state/lock/rb`,
  `oem gsc rescue`, `oem gsc version`, `oem gsc header`.
- [Quarkslab/titanm](https://github.com/quarkslab/titanm) — `bin2rec` for Citadel, which
  showed that the Dauntless frame format is the same (0x420/0x3d8) and how the hashes
  are computed.

### 3.2. Which firmware is actually running

```bash
fastboot oem gsc version
```

```text
(bootloader) 0.3.2/nugget_v0.0.ab15203921-02e2916-r 2026-04-14 19:57:17 ...
(bootloader) Chip:    Google Dauntless D2 (evt)
(bootloader) RO_A:  * 0.1.114/b83a1ea7 ok
(bootloader) RO_B:    0.1.112/5b1bcd3a ok
(bootloader) RW_A:  * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
(bootloader) RW_B:    0.3.2/nugget_v0.0.ab14866175-df247c2-r ok
```

Three images are stored in `/vendor/firmware/dauntless/`. Comparing them with
`scripts/inspect_ec.py`:

```text
evt.ec.bin:
  RO_A @ 0x00000: version=1.114 timestamp=0x6787e46b
  RW_A @ 0x20000: version=3.2   timestamp=0x69df21fe rw_length=0x40000 hash=nugget_v0.0.ab15203921-02e2916-r
  RO_B @ 0x80000: version=1.114
  RW_B @ 0xa0000: version=3.2

d3m2.ec.bin:
  RO_A @ 0x00000: version=2.114 timestamp=0x6787e476
  RW_A @ 0x20000: version=2.2   timestamp=0x69df21ff rw_length=0x40000 hash=nugget_v0.0.ab15203921-02e2916-r
```

Our chip runs **EVT** firmware (`RO 0.1.114`, `RW 0.3.2`), so the rescue has to be built
from **`evt.ec.bin`**. `d3m2.ec.bin` is the retail variant and must not be flashed onto
an EVT chip.

### 3.3. Dauntless flash map

From the headers and `rw_length`:

```text
0x00000..0x17000  RO_A     (0x17000 bytes)
0x20000..0x60000  RW_A     (rw_length=0x40000; data ends around 0x5fd28, followed by 0xFF)
0x60000..0x80000  SFS A    (persistent state, 128 KiB)
0x80000..0x97000  RO_B
0xa0000..0xe0000  RW_B
0xe0000..0x100000 SFS B    (backup persistent state, 128 KiB)
```

The official rescue writes only `RW_A`: frames start at `0x20000`, length is `rw_length`
(`0x40000`), and the last frame is padded with `0xFF`. For `evt.ec.bin` that is
**267 frames**, with the last frame starting at `0x5fe70`.

---

## 4. Building `.rec` and the experiments

### 4.1. Tools

We wrote two scripts:

- `scripts/build_dauntless_rec.py` — builds the official `.rec` and appends extra frames
  for a requested range (in our case, zero frames);
- `scripts/verify_dauntless_rec.py` — checks hashes/sequence and prints zero ranges.

The frame formula matches Quarkslab's `bin2rec.py` and the Perlica description:

```text
fh = SHA256(seq_le32 + offset_le32 + payload984)
frame = fh + seq_le32 + offset_le32 + payload984 + ack
ack = SHA256(frame_without_ack).replace(0x00, 0x01)
last frame seq |= 0x80000000
```

### 4.2. First attempt: zero only the assumed slot B AVB record

By analogy with Citadel (Pixel 4: `0x70800..0x71b38`), we assumed the Dauntless AVB
record sits in slot B SFS at `+0x800` from the SFS start: `0xe0000 + 0x800 = 0xe0800`,
length `0x1338`.

Built:

```bash
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero.rec --zero 0xe0800:0x1338
```

Then:

1. In Android as root: `citadel_updater --erase=0xc05fefee` →
   `Citadel erase and reboot requested`.
2. `adb reboot bootloader` (adb was still alive) → fastboot.
3. `fastboot stage evt_zero.rec` (280 KB) → OK.
4. `fastboot oem gsc rescue` → OK (~5 s), `RW_A ok`, `RW_B Error`.
5. State check: **`Production state: 1`, `Lock[0..3] = 1,1,1,0`** — the AVB state was
   not reset! The rescue accepted the extra frames and completed successfully (so writes
   at `0xe0800` were not rejected).

Conclusion: either the slot B AVB record is not at `0xe0800`, or the zero range was too
small. We did not chase the exact AVB record address in the Dauntless firmware (that would
need a separate RISC-V reverse engineering effort); instead we used a more robust approach:
wipe the **entire slot B SFS**.

### 4.3. Second attempt: wipe the whole slot B SFS

Range `0xe0000..0xff800` (`0xe0000:0x1f800`) covers all of slot B SFS except the last
`0x800` bytes before `0x100000` (the last frame ends at `0xffb60`, staying inside flash):

```bash
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800
python3 scripts/verify_dauntless_rec.py evt_zero_sfsb.rec
```

```text
frames=399 size=421344 first=(0x0, 0x20000) last=(0x8000018e, 0xff788)
zero-payload range: 0xe0000..0xff800
OK
```

In fastboot:

```bash
fastboot stage evt_zero_sfsb.rec          # 411 KB
fastboot oem gsc rescue                   # OK ~6.6s
```

Result:

```text
GSC AVB state:
  Version:        1
  Bootloader state: 0
  Production state: 0
  Lock[0]: 0
  Lock[1]: 0
  Lock[2]: 0
  Lock[3]: 0

RO_A: * 0.1.114/b83a1ea7 ok
RO_B:   0.1.112/5b1bcd3a ok
RW_A: * 0.3.2/nugget_v0.0.ab15203921-02e2916-r ok
RW_B:   Error

get_unlock_ability: 1
unlocked: yes
```

`fastboot flashing unlock` was no longer needed — the bootloader reported
`device already unlocked`. After a reboot, `fastboot oem gsc avb state` showed
`Bootloader state: 1`, while `Production state: 0` and `Lock[0..3] = 0` persisted and
`unlocked: yes` remained.

Then `fastboot -w` (erased `userdata`/`metadata`; the `File system type raw not supported`
warnings did not prevent it) and `fastboot reboot` — the phone booted into the Android
first-boot setup. ADB showed `unauthorized` after the wipe because the old keys were in
the erased data.

---

## 5. Why it worked

1. `NUKE_FROM_ORBIT` (Nugget command 5, magic `0xC05FEFEE`) erases the slot A persistent
   SFS and user secrets. This leaves the slot A AVB state empty.
2. A normal official rescue wipes `RW_B` (which became `Error`) but does **not** touch the
   slot B SFS. Without extra zero frames, the AVB migration on boot simply copies the old
   state from slot B to slot A — the locks survive.
3. The GSC rescue loader accepts frames with arbitrary `flash_offset` values within flash
   (the check is coarse and is not limited to `RW_A`). Zero frames with offsets in
   `0xe0000..0xff800` wipe the slot B SFS.
4. On boot/state load, the GSC AVB app sees that neither slot A (erased) nor slot B
   (zeroed) holds valid AVB state. The migration rebuilds the default state:
   `Version 1`, `Bootloader state` temporarily 0, `Production state 0`,
   `Lock[0..3] = 0`.
5. With `production=0` and all locks cleared, the bootloader treats the device as
   unlockable: `get_unlock_ability: 1`, `unlocked: yes`.

GSC cryptography (RO/RW signatures, Google carrier-unlock token verification) is not
broken: the exploit abuses a logic flaw in rescue frame address handling and in AVB-state
migration.

---

## 6. Limitations and untested parts

- Verified on **one** `raven` unit (`G8V0U`, Verizon) with **EVT** GSC firmware
  `0.1.114/0.3.2`. Retail firmware (`d3m2.ec.bin`) and other GSC versions were not tested;
  the method likely works the same way, but verify `evt`/`d3m2`/`proto11` and be prepared
  for a brick.
- The exact AVB record address in the Dauntless slot B SFS was not found; we wipe the
  whole slot B SFS. That destroys other persistent data in slot B (keymaster/weaver etc.),
  but after erasing slot A and `fastboot -w` the phone booted successfully.
- `RW_B` remains `Error`. It does not affect operation; restoring slot B was not required
  and was not tested.
- Relocking (`fastboot flashing lock`) with `Production state: 0` is dangerous and was
  not tested; **do not do it**.
- Data is irreversibly erased at several stages.

---

## 7. Timeline of key commands

```text
# 1. Recon
adb shell getprop ... ; adb shell 'su -c id'
adb reboot bootloader
fastboot getvar unlocked            -> no
fastboot oem gsc version            -> Dauntless D2 (evt), RO 0.1.114, RW 0.3.2
fastboot oem gsc avb state          -> Production 1, locks 1,1,1,0
fastboot oem gsc avb lock 0 0       -> FAILED: write not allowed in prod mode
fastboot reboot

# 2. Preparation
adb exec-out 'su -c "cat /vendor/firmware/dauntless/evt.ec.bin"' > evt.ec.bin
python3 scripts/inspect_ec.py evt.ec.bin
python3 scripts/build_dauntless_rec.py evt.ec.bin evt.rec
python3 scripts/build_dauntless_rec.py evt.ec.bin evt_zero_sfsb.rec --zero 0xe0000:0x1f800

# 3. Erase slot A (root)
adb shell 'su -c "/vendor/bin/hw/citadel_updater --erase=0xc05fefee"'
# -> Citadel erase and reboot requested

# 4. Rescue
adb reboot bootloader
fastboot stage evt_zero_sfsb.rec
fastboot oem gsc rescue             -> OK, WARNING: wipe userdata by fastboot -w
fastboot oem gsc avb state          -> Production 0, Locks 0,0,0,0
fastboot flashing get_unlock_ability -> 1
fastboot getvar unlocked            -> yes

# 5. Finish
fastboot -w
fastboot reboot
```

---

## 8. References

- [Ad019El/pixel3xl-verizon-bootloader-unlock](https://github.com/Ad019El/pixel3xl-verizon-bootloader-unlock)
- [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock)
- [Recovering a Titan — rwhu.helluvaos.com](https://rwhu.helluvaos.com/posts/perlica)
- [hack-different/pixel-restore](https://github.com/hack-different/pixel-restore)
- [quarkslab/titanm](https://github.com/quarkslab/titanm)
- [AOSP external/nos/host/generic](https://android.googlesource.com/platform/external/nos/host/generic)
- [XDA: fastboot oem commands (Pixel)](https://xdaforums.com/t/fastboot-oem-commands.4714256/)
