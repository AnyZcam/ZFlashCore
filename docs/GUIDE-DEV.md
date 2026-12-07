# sappOS / ZFlashCore — Developer-Extract Agent Operations Guide

This guide is a self-contained operational manual for agents and engineers
operating **developer-extract builds** (`dev_extract=1`) of sappOS / ZFlashCore
via the `sapp` host CLI (`host/sapp-client`).

Start with [GUIDE-PRODUCTION.md](GUIDE-PRODUCTION.md) for connection basics,
exit codes, batching, card deployment rules, plugin lifecycle, and the `flash`
verb contract — every production verb works identically on dev-extract builds.
This guide covers **what dev-extract adds**, how to use low-level memory, NOR,
and NAND verbs safely, and the **mandatory guardrails** that prevent bricking
hardware.

---

## 1. Confirming a Dev-Extract Build

Verify that the connected camera is running a dev-extract image before issuing
dev verbs:

```sh
# Check baked build identity (view 4) — look for "dev_extract": true
sapp ver

# Inspect negotiated model profile and advertised opcode bitmap
sapp hello
```

- If the image was built with `--text-shell` (legacy interactive text prompt),
  pass the global `--text` flag (`sapp --text ver`) so the client upgrades the
  CDC session with `api 1` before sending SAP1 `HELLO`. Standard framed-only
  dev-extract builds accept binary `HELLO` immediately.
- If a verb is not advertised in `HELLO`, `sapp` refuses it locally or the
  device returns `UNSUPPORTED`. Never assume a dev verb is present without
  checking `sapp hello`.

---

## 2. Routing Bitmap Differences (Production vs. Dev-Extract)

Exact 32-byte SAP1 capability bitmap (`sapp_framed_ops` in
`payload/client_framed_dispatch.c`) for Milestone N builds:

| Byte | Production (`dev_extract=0`) | Dev-Extract (`dev_extract=1`) | Opcodes Added in Dev-Extract |
| --- | --- | --- | --- |
| `[0]` | `0x1e` | `0x1e` | *(same: `0x01` HELLO, `0x02` STATUS, `0x03` CANCEL, `0x04` CONFIRM)* |
| `[2]` | `0xff` | `0xff` | *(same: `0x10..0x17` VER, INFO, LIST, UPLOAD, CHECK, INSTALL, REVERT, FLASH)* |
| `[3]` | `0x01` | `0x01` | *(same: `0x18` HISTORY + `history purge`)* |
| `[4]` | `0x7c` | `0xff` | **`0x20` MEM_READ (`peek`), `0x21` MEM_WRITE (`poke`), `0x27` SECTOR_DUMP** |
| `[5]` | `0x02` | `0x03` | **`0x28` POWEROFF (`shutdown`)** *(returns `UNAVAILABLE` unless `SAPP_ZR_POWEROFF`)* |
| `[6]` | `0x00` | `0x3f` / `0xbf` / `0xff` | **`0x30..0x35`** (`nor-id`, `nor-stat`, `nor-read`, `nor-hash`, `nor-pull`, `nor-dump`); bit 6 **`0x36` (`nor-sfdp`)** if `PAYLOAD_NOR_RW265`; bit 7 **`0x37` (`nor-program`)** if writable NOR |
| `[7]` | `0x00` | `0x0f` / `0x70` / `0x7f` | Bits 0..3 **`0x38..0x3b`** (`nor-erase`, `nor-write-inline`, `nor-push`, `nor-write-stream`) if writable NOR; bits 4..6 **`0x3c..0x3e`** (`nor-plugin-check`, `nor-plugin-apply`, `nor-revert`) if `PAYLOAD_SAPPATCH` |
| `[8]` | `0x00` | `0xff` | **`0x40..0x47`** (`nf-init`, `nf-configure`, `nand-read`, `nand-pin`, `nand-unpin`, `nand-raw`, `nand-scan`, `nand-scout`) |
| `[9]` | `0x00` | `0x3f` | **`0x48..0x4d`** (`nand-scout-status`, `nand-scout-record`, `nand-dump`, `nand-pull`, `nand-verify`, `nand-stage`) — **bits 6–7 (`0x4e`, `0x4f`) are NOT routed** |
| `[10]` | `0x00` | `0x13` / `0x73` | **`0x50` (`nand-lstat`), `0x51` (`nand-lread`), `0x54` (`nand-lpull`)**; bits 5–6 **`0x55..0x56`** (`nand-plugin-check`, `nand-plugin-apply`) if `PAYLOAD_SAPPATCH` — **bits 2–3 (`0x52`, `0x53`) are NOT routed** |
| `[12]` | `0x00` | `0x00` (N) / `0x07`–`0x0f` (C2) | **`0x60..0x63`** (`inp-init`, `inp-once`, `inp-regs`, `noc-replay`) exist **only on Milestone C2 research builds**, unrouted on Milestone N |

### Important Unrouted Opcodes on Current Milestone N Builds

Although `sapp` retains client-side encoders for legacy compatibility, the
following opcodes are **NOT routed** in Milestone N `sapp_framed_ops` or
`sap1_dev_execute`:
- `0x4e` (`nand-write`), `0x4f` (`nand-erase`), `0x52` (`nand-lwrite`),
  `0x53` (`nand-ldiscard`) — use `sapp flash li` or `sapp install` for supported
  logical NAND updates.
- `0x60..0x63` (`inp-init`, `inp-once`, `inp-regs`, `noc-replay`) — Milestone C2
  research builds only.

---

## 3. Memory, MMIO, Raw Storage, and Power Verbs

### `mem-read` (`peek`, opcode `0x20`) — Read-Only, Fault-Guarded

```sh
sapp mem-read <address> [<len>]
```

- **Alignment & bounds**: `<address>` must be 4-byte aligned. `<len>` defaults
  to **`256` (`0x100`) bytes** when omitted; when supplied, must be a multiple
  of 4 from `4` to `1024` bytes (`0x400`), with no 64-bit wrap.
- **Safety boundary**: executes 32-bit loads through `probe_load32` under an
  installed EL3 exception vector. A bus/data abort does **not** hang the camera;
  the device traps the fault and reports `ESR`, `FAR`, and `ELR` in error text.
- **Output**: 16-byte rows (`<16hex_addr>  <16 byte pairs>  <ASCII>`). Bytes are
  printed in ascending address order (word 0 little-endian = bytes `0..3`, word
  1 = bytes `4..7`). Always count hex pairs when decoding register words.
- **Common uses**:
  - Read NOR directly via the DAC memory-mapped window (`0x40000000+`):
    `sapp mem-read 0x40000000 64`
  - Sample hardware strap registers (e.g. NOR geometry strap `0x0d151058`):
    `sapp mem-read 0x0d151058 4`
  - Inspect live diagnostic structs whose addresses are printed by
    `sapp ver 0x1` (`usb_diag`, `app_diag`, `probe_fault`, `shell_diag`,
    `perf_diag`).

### `mem-write` (`poke`, opcode `0x21`) — Mutating, NO Address Whitelist

```sh
sapp mem-write <address> <u32_value>
```

- **Behavior**: performs one 4-byte-aligned fault-guarded 32-bit store
  (`probe_store32`), then immediately reads the word back (`probe_read32`) and
  reports `OK 0x<addr> wrote=0x<val> read=0x<rb>` or `ERR readback mismatch ...`
  (write-only / write-1-to-clear registers may legitimately read back a
  different value).
- **Side effects tracked by firmware**:
  - Writes to NOR DAC window (`0x40000000..0x47ffffff`) or OSPI controller MMIO
    (`0x0e007000..0x0e007fff`) mark boot `fw_stock` stale.
  - Writes to NAND controller MMIO (`0x17800000..0x17803fff`,
    `0x17a00000..0x17a00fff`) or the NAND RAM arena invalidate cached FTL state.
- **Hardware hazard**: there is **no address policy**. Writing to wrong clocks,
  power controllers, memory controllers, or live code/stack RAM can immediately
  wedge or reset the SoC. Verify every address and value twice before running.

### `sector-dump` (opcode `0x27`) — Read-Only

```sh
sapp sector-dump <lba>
```

Reads one raw 512-byte sector directly from the block device (NVMe/SD),
bypassing FatFs. Useful for checking MBR (`LBA 0`) and GPT header (`LBA 1`)
partition tables on the boot card.

### `shutdown` (opcode `0x28`, deprecated alias `poweroff`) — ZR-Only Dev

```sh
sapp shutdown
```

Available only on dev-extract builds compiled with `SAPP_ZR_POWEROFF` (currently
ZR). Verifies DMA/USB leases are retired, syncs the card, delivers `FIN`
(`SHUTDOWN stock=loader-gpio`), and then drops camera power via the stock
loader GPIO sequence. Returns `UNAVAILABLE` on other models and production
builds.

---

## 4. NOR Observation, Backup, and Mutation Verbs

The mapped NOR software window is 128 MiB (`0x00000000..0x07ffffff`, corresponding
to physical DAC window `0x40000000..0x47ffffff`). Erase unit size depends on
model (`128 KiB` = `0x20000` on ZR/Z6III/Z9; `64 KiB` = `0x10000` on
Z8/Zf/Z5II — check `sapp hello`).

### Read-Only NOR Inspection & Full Backup

```sh
# Identify NOR part (3-byte JEDEC) and check controller/poison/status registers
sapp nor-id
sapp nor-stat

# Optional SFDP probe (RW265 builds only: 0=octal-DDR, 1=SDR3, 2=SDR4)
sapp nor-sfdp 0

# Quick hex display (1..1024 bytes)
sapp nor-read 0x0 64

# Fast on-device IEEE CRC-32 (1 B .. 128 MiB, zero USB bulk transfer)
sapp nor-hash 0x0 0x160000            # hash entire boot region
sapp nor-hash 0x160000 0x20000        # hash single 128 KiB unit (unit 11)

# Full 128 MiB backup directly to host (verified atomic PATH.part -> PATH)
sapp nor-pull 0 0x08000000 --out ./nor-full-backup.bin

# Alternate: dump full 128 MiB (or aligned range) to card root, then pull/verify
sapp nor-dump 0 NOR_FULL.BIN
sapp nor-dump 1 0x0 0x160000 NOR_BOOT.BIN
sapp card-hash NOR_FULL.BIN
```

### NOR Mutation Verbs and Confirmation Contract

Every dev NOR write/erase verb (`0x37..0x3b`) enforces a **live whole-unit
CRC-32 confirmation contract** against the target erase unit:

| Command | Opcode | Effect on Target Erase Unit | Confirmation Form | `--no-confirm` Form (Ordinary Units Only) |
| --- | --- | --- | --- | --- |
| `nor-program` | `0x37` | Programs 4–32 inline bytes (**1->0 bit clearing ONLY; NO erase**) | `sapp nor-program <off> 1 <unit_crc32> --in PATH` | `sapp nor-program <off> --no-confirm --in PATH` |
| `nor-erase` | `0x38` | Erases whole unit `<unit_index>` to all-`0xFF` | `sapp nor-erase <unit_index> <unit_crc32>` | `sapp nor-erase <unit_index> --no-confirm` |
| `nor-write-inline` | `0x39` | **ERASES WHOLE UNIT** + programs 4–32 inline bytes (rest becomes `0xFF`!) | `sapp nor-write-inline <off> <unit_crc32> --in PATH` | `sapp nor-write-inline <off> --no-confirm --in PATH` |
| `nor-push` | `0x3a` | Erases + programs one complete erase unit (128 KiB or 64 KiB) from `--in` | `sapp nor-push <unit_off> <unit_crc32> --in PATH` | `sapp nor-push <unit_off> --no-confirm --in PATH` |
| `nor-write-stream` | `0x3b` | **ERASES WHOLE UNIT** + programs aligned streamed span (rest becomes `0xFF`!) | `sapp nor-write-stream <off> <unit_crc32> --in PATH` | `sapp nor-write-stream <off> --no-confirm --in PATH` |

Critical rules for NOR mutation verbs:
1. **`nor-program` requires `has_hash=1 <unit_crc32>` unless `--no-confirm` is
   set**: passing `0` without `--no-confirm` is **always rejected** with
   `BAD_ARGS` (`code=1`). When `--no-confirm` is passed, omit both `has_hash`
   and `unit_crc32` from argv (`sapp` sets the wire flag `0x80` itself).
2. **`--no-confirm` is REFUSED on danger units and poisoned NOR**: boot units,
   calibration/identity tail units, and any unit when `nor-stat` reports
   `poisoned=1` **always** reject `--no-confirm` and require the live whole-unit
   CRC-32 obtained from `sapp nor-hash <unit_off> <unit_size>`.
3. **`nor-write-inline` and `nor-write-stream` destroy untouched bytes in the
   unit**: both erase the ENTIRE 128 KiB / 64 KiB erase unit before programming
   only `[flash_off, flash_off+len)`, turning all other bytes in that unit into
   `0xFF`. To update a few bytes while preserving the rest of a unit, read the
   whole unit with `nor-pull`, patch locally, and write the complete unit back
   with `nor-push`.
4. **Always prefer whole-unit `nor-push`**: clean erase + 512-byte chunked
   program + inline readback verification, followed by the mandatory boot sweep
   (§7.2).

---

## 5. NAND Observation and Backup Verbs

Managed NAND geometry is identical across all six supported models:
- 1,024 managed physical blocks (`0..1023`), 64 pages/block (`0..63`) = `65,536`
  physical pages (`128 MiB` main data).
- Page layout: `2,048` B main + `24` B ordinary spare metadata (`2,072` B raw
  observation).
- Logical FTL (`ANAND`): maps `65,536` logical page numbers (LPNs `0..65535`).
  LPN `0` is the `"NISI"` Linux volume header; LPNs `0xa740..0xd73f` are the
  private `SAPHIST2` plugin history archive.

### Controller Bring-Up (Only if Not Already Configured at Boot)

Check `nf_state` in `sapp status 2` or `sapp info`. If uninitialized:

```sh
sapp nf-init
sapp nf-configure
```

### Ordinary Physical & Logical NAND Observation and Backup

```sh
# Read one physical page (block 0..1023, page 0..63) under ordinary ECC
sapp nand-read 10 0

# Stream full physical NAND (1024 blocks) to host as NDP2 (2088 B/page)
# Requires a nonzero 32-bit native_nonce; refused if plugin history is occupied.
sapp nand-pull 0x00000001 --out ./nand-phys-full.ndp2

# Stream a physical range (inclusive endpoints: first_blk first_pg last_blk last_pg)
sapp nand-pull 0x00000002 616 0 619 63 --out ./nand-map.ndp2

# Alternate: dump physical NAND to card files and verify capture CRCs
sapp nand-dump
sapp nand-verify

# Mount logical FTL and inspect volume/map statistics
sapp nand-lstat

# Read one logical page (e.g. LPN 0 = NISI volume header)
sapp nand-lread 0

# Stream logical pages [first_lpn..last_lpn] inclusive as NDP2 (2064 B/page)
# By default refuses publication if any requested LPN is unmapped; add
# --allow-unmapped when pulling sparse ranges.
sapp nand-lpull 0 13373 --out ./nisi-logical.ndp2
sapp nand-lpull 0 65535 --allow-unmapped --out ./nand-logical-all.ndp2
```

**NDP2 stream record sizes**:
- Physical (`nand-pull`, format `2`): `16 B` record header + `2,048 B` main +
  `24 B` spare meta = **`2,088 B/page`**, wrapped in CRC-checked NDP2 frames.
- Logical (`nand-lpull`, format `3`): `16 B` record header + `2,048 B` main =
  **`2,064 B/page`**.

### RAW24 Diagnostic Verbs (One-Way Controller Mode Change Until Reboot)

`nand-raw` (`0x45`), `nand-scan` (`0x46`), and `nand-scout` (`0x47`, plus
`nand-scout-status` `0x48` and `nand-scout-record` `0x49`) switch the NAND
controller from ordinary ECC mode to **RAW24** (no-ECC) mode for low-level
volume-header / BCH parity analysis:

- **One-way lockout**: once any RAW24 verb runs, ordinary `nand-read`,
  `nand-pull`, `nand-dump`, and logical FTL verbs (`nand-lstat`/`nand-lread`/
  `nand-lpull`/`history`/`flash li`) are **locked out until a cold reboot**.
  Always finish all ordinary/FTL reads before running RAW24 diagnostics.
- `nand-scan <nonce> 0` sweeps page 0 of all 1,024 blocks; `mode=1` applies
  stock MAIN stop rules (10 nonzero blocks, 2 ANAND signatures, or block 1023).
- `nand-scout <nonce> <block>` records up to 4 sequential RAW24 observations
  into RAM slots `0..3`, readable via `nand-scout-status` and
  `nand-scout-record <0..3>`.

### Scoped Dev Plugin Verbs

Dev-extract builds also route single-media plugin opcodes (`0x3c`
`nor-plugin-check`, `0x3d` `nor-plugin-apply`, `0x3e` `nor-revert`, `0x55`
`nand-plugin-check`, `0x56` `nand-plugin-apply`). For ordinary multi-member
plugin testing, prefer the production verbs (`check`, `install`, `revert`).

---

## 6. Instrumentation and Diagnostic Surfaces

Dev-extract builds expose rich non-invasive diagnostics:

1. **Whiteboard View 2 (`sapp status 2 [--ep0]`)**: in addition to production
   boot status, dev builds populate:
   - `strap`: 32-bit hardware strap register (e.g. `0x0d151058`, where bit 9
     distinguishes 128 KiB vs 64 KiB NOR geometry).
   - `card_model`, `card_serial`, `card_firmware`, `card_sectors`, `fs_bytes`,
     `fs_free`, `fatfs_type`, `fatfs_result`, `nvme_ready`.
   - `nor_poison`: sticky NOR poison flag (`0` clean, `1` poisoned).
   - `crc_hw`, `probe_ready`, `usb_speed` (HS vs SS), `battery_reason`.
   - `cpu`: EL3 boot register snapshot (`current_el`, `sctlr`, `scr`, `spsel`,
     `daif`, `vbar`).
2. **Echo `ver` (`sapp ver 0x1`)**: returns the firmware build tag plus the RAM
   addresses of `usb_diag`, `app_diag`, `probe_fault`, `shell_diag`, `perf_diag`,
   and `crc_hw`. You can inspect those structs non-invasively with `mem-read` in
   the same session (no DTR disconnect between reads).
3. **`nor-stat`**: shows `cmd`, `transfer`, `geometry`, `poisoned` (+ `cause` if
   set), `status05` (NOR Status Register), and `status70` (Flag Status
   Register).
4. **Whiteboard View 3 (`sapp status 3 [--ep0]`)**: real-time dual-leg progress
   for `flash both` / `install` / `revert` (`li` and `eg` legs, `mode`,
   `active`, `touched`, `cancel_requested`, `force`, per-leg `phase_name`,
   `units_done`/`units_total`, `failures`, `media_error`).
5. **Whiteboard View 4 (`sapp ver [--ep0]` / `sapp status 4 [--ep0]`)**: baked
   `git_hash`, `inputs_hash`, `build_utc`, `dirty`, `dev_extract`, `text_shell`,
   `wcid`, `profile_name`, and `model`.

---

## 7. Operational Dangers and Mandatory Guardrails

Low-level dev verbs bypass high-level firmware abstractions. Violating these
rules can permanently brick a camera (requiring external SPI programmer
recovery).

### 7.1 NOR Danger-Unit Map

Units inside protected ranges carry bootloader, DDR training, and factory
calibration/identity data. They ALWAYS refuse `--no-confirm`:

| Model(s) | Erase Unit | Boot / Boot-Param Danger Units | Writable EG Window | Calibration / Identity Tail Danger Units |
| --- | --- | --- | --- | --- |
| `ZR` | 128 KiB | `0..10` (`u0` firststage, `u7` boot params) | `11..799` | `800..1023` |
| `Z6III` | 128 KiB | `0..10` (`u0` firststage, `u7` boot params) | `11..715` | `716..1023` |
| `Z9` | 128 KiB | `0..10` (`u0` firststage, `u4` DDR save) | `11..715` | `716..1023` |
| `Z8`, `Zf`, `Z5II` | 64 KiB | `0..21` (`u0` firststage, `u14..15` boot params) | `22..1431` | `1432..2047` |

**Never** erase or overwrite calibration/identity tail units or DDR save units
without an independently verified full-NOR backup and explicit engineering plan.

### 7.2 Mandatory Post-Write Boot-Integrity Sweep

**After ANY NOR mutation (`nor-push`, `nor-erase`, `nor-program`,
`nor-write-inline`, `nor-write-stream`), BEFORE powering off or rebooting the
camera**:

1. Re-hash the **entire boot region** (`0x0..0x160000`, i.e., units `0..10` on
   128 KiB models or `0..21` on 64 KiB models) AND every **neighboring unit** of
   the unit(s) you modified:
   ```sh
   # Example on a 128 KiB model after modifying unit 11 (0x160000):
   sapp nor-hash 0x0 0x160000          # MUST match pre-write boot CRC-32!
   sapp nor-hash 0x160000 0x20000      # target unit 11
   sapp nor-hash 0x180000 0x20000      # neighbor unit 12
   ```
2. Target-unit readback alone does **NOT** detect collateral erase/program on
   adjacent or aliased boot units. If any unexpected unit hash changes, **DO NOT
   POWER OFF** — restore the affected unit from your backup with `nor-push`
   while the live SAPP session is still running!

### 7.3 Whole-Unit Erase Trap (`nor-write-inline` / `nor-write-stream`)

`nor-write-inline` (`0x39`) and `nor-write-stream` (`0x3b`) **erase the entire
64 KiB / 128 KiB erase unit**, setting every byte outside `[flash_off,
flash_off+len)` to `0xFF`. Never use them to patch a few bytes inside a
populated unit — use `nor-pull` -> patch offline -> `nor-push` (full unit), or
`nor-program` if strictly clearing `1 -> 0` bits.

### 7.4 NOR Poison Latch (`nor-stat` `poisoned=1`)

If any NOR bus, timeout, or flash-status error occurs, the driver latches
`nor_diag.poisoned = 1` with the first failure cause:
- `status05`/`status70` in `nor-stat` are flagged stale.
- `--no-confirm` is refused on **all** units (even ordinary units) until reboot.
- Stop and investigate the cause (`sapp nor-stat`) before attempting any further
  NOR writes.

### 7.5 Pre-Mutation Checklist for Dev Operations

1. Confirm regulated DC power or a freshly charged battery.
2. Capture and verify a full baseline backup before touching flash:
   - `sapp nor-pull 0 0x08000000 --out ./baseline-nor.bin`
   - `sapp nor-hash 0x0 0x160000` (record boot-region CRC-32)
   - `sapp nand-pull 0x00000001 --out ./baseline-nand-phys.ndp2` (when history is
     empty)
3. Check `sapp nor-stat` (`poisoned=0`) and `sapp status 2` (`strap`, `mount_state`).
4. Run mutations with explicit live whole-unit CRC-32 confirmation; reserve
   `--no-confirm` for scripted ordinary-unit workflows where unit bounds are
   verified programmatically.
5. After every NOR mutation, execute the mandatory boot-integrity + neighbor
   `nor-hash` sweep (§7.2) before powering off or rebooting.
