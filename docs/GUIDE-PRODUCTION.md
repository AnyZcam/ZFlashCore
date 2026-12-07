# sappOS / ZFlashCore — Production Agent Operations Guide

This guide is a self-contained operational manual for agents and operators
working with **production builds** (`dev_extract=0`) of sappOS / ZFlashCore via
the `sapp` host CLI (`host/sapp-client`). No prior familiarity with ZFlashCli,
`sapp`, or SAP1 is assumed.

For developer/extraction builds (`dev_extract=1`, adding `mem-read`/`mem-write`,
raw `nor-*`, and `nand-*` verbs), see [GUIDE-DEV.md](GUIDE-DEV.md).

---

## 1. Architecture and CLI Contract

`sapp` speaks the **SAP1 v1** binary framed protocol over a USB CDC-ACM serial
device exposed by a camera booted into `SAPPLED.BIN` (`VID:PID 1209:0001`).

### Invoking `sapp`

```sh
sapp [GLOBAL FLAGS] COMMAND [FLAGS] [OPERANDS] [+ COMMAND ...]
sapp help [COMMAND [SUBCOMMAND]]
sapp COMMAND [SUBCOMMAND] --help
```

- **Port selection**:
  - Linux: defaults to `/dev/serial/by-id/usb-1209_0001-if00` when `--tty` and
    `$SAPP_TTY` are unset.
  - macOS / Windows: pass `--tty /dev/tty.usbmodemXXXX` or `--tty COM3`, or set
    `SAPP_TTY`.
- **Single-session lock**: every `sapp` invocation acquires an exclusive
  per-device host lock, opens the tty, performs a fresh CDC epoch and SAP1
  `HELLO`, executes its command(s), and closes the tty on exit. Never run two
  concurrent CDC commands against the same camera.
- **Streams & machine-readable output**:
  - `stdout`: one JSON result object per executed command (NDJSON). Each record
    contains `op`, `opcode`, `id`, `result`, `code`, `phase`, `detail`, `job`,
    `exit`, `sent`, `in_doubt`, `retry_safe`, and command-specific `text`,
    `data`, `stream`, `staging`, `output`.
  - `stderr`: NDJSON diagnostic and progress events (`hello`, `progress`,
    `note`, `error`, `exit`).
  - Exception: when `--out -` is used to stream a binary file to stdout, stdout
    carries **only** the raw file bytes and the JSON result moves to stderr with
    `"t":"result"`.
- **Exit codes** (always check the exit code rather than scraping prose):
  - `0` — success (or local `--ep0` unavailable check)
  - `1` — device refusal/failure, or host-side CRC/SHA verification failure
  - `2` — usage error, missing/unreadable local file, or local permission error
    (`sent=false`; nothing reached the device)
  - `3` — transport/link/protocol error or missing `FIN` (inspect `in_doubt`)
  - `4` — timeout (connect, busy tty lock, idle, or whole-request timeout)
  - `5` — confirmation required, declined, or mismatched
  - `130` — interrupted (`SIGINT` / `SIGTERM`)
- **Out-of-band status (`--ep0`)**: `sapp status [<view>] --ep0` and
  `sapp ver --ep0` read the device's RAM whiteboard over a USB vendor control
  transfer without opening or locking the serial tty. Safe to poll while another
  process owns the tty.
  - Linux requires usbfs write permission (`host/99-sapp-usb.rules`).
  - Windows uses the WinUSB binding on interface 2 (`MI_02`).
  - macOS returns `result="UNAVAILABLE"`, `exit=0`.
- **Batching**: combine read-only commands in one session with `+` or `--next`
  to avoid repeated CDC reconnect handshakes. Always place `+` / `--next`
  immediately after each command's own operands (otherwise a command with an
  optional operand like `ver` will consume the next command's name):
  ```sh
  sapp batch ver --next info --next history
  sapp status 0 + status 1 + history
  ```
- **Local help**: `sapp help`, `sapp help <verb>`, `sapp help flash eg`,
  `sapp help flash --force eg`, and `sapp help history purge` all work offline.

---

## 2. Supported Models and Geometry

After `HELLO`, `sapp` resolves the device-reported `model` string (dev name or
publish display alias) to its hardware geometry profile (`sapp hello` returns
this under `data.profile`):

| Model | Alias | NOR Erase Unit | NOR Units | Boot Danger Units | EG/MAIN Window | Tail Danger Units | Card Slot for SAPP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ZR` | `M1` | 128 KiB (`0x20000`) | 0–1023 | `0..10` (`0x000000..0x15ffff`) | `11..799` (`0x160000..0x63fffff`) | `800..1023` | CFexpress only |
| `Z8` | `M2` | 64 KiB (`0x10000`) | 0–2047 | `0..21` (`0x000000..0x15ffff`) | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` | CFexpress (slot B) |
| `Z6III` | `M3` | 128 KiB (`0x20000`) | 0–1023 | `0..10` (`0x000000..0x15ffff`) | `11..715` (`0x160000..0x597ffff`) | `716..1023` | CFexpress (slot 1) |
| `Zf` | `M4` | 64 KiB (`0x10000`) | 0–2047 | `0..21` (`0x000000..0x15ffff`) | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` | SD (UHS-II) |
| `Z5II` | `M5` | 64 KiB (`0x10000`) | 0–2047 | `0..21` (`0x000000..0x15ffff`) | `22..1431` (`0x160000..0x597ffff`) | `1432..2047` | SD **slot 2** only |
| `Z9` | `M7` | 128 KiB (`0x20000`) | 0–1023 | `0..10` (`0x000000..0x15ffff`) | `11..715` (`0x160000..0x597ffff`) | `716..1023` | CFexpress |

Shared NAND geometry across all six models:
- 2,048-byte logical pages, 64 pages per physical erase block, 1,024 managed
  blocks (`65,536` managed logical pages).
- Private plugin history arena (`SAPHIST2`): LPNs `0xa740..0xd73f` (`12,288`
  pages = 24 MiB, completely outside the LI/NISI OS partition).

---

## 3. Production Verb Surface and HELLO Bitmap

A production build (`PAYLOAD_DEV_EXTRACT=0`) advertises **exactly** the
following 32-byte SAP1 capability bitmap in `HELLO` (`sapp_framed_ops`):

| Byte | Hex | Advertised Opcodes |
| --- | --- | --- |
| `[0]` | `0x1e` | `0x01` HELLO, `0x02` STATUS, `0x03` CANCEL, `0x04` CONFIRM |
| `[2]` | `0xff` | `0x10` VER, `0x11` INFO, `0x12` LIST, `0x13` UPLOAD, `0x14` CHECK, `0x15` INSTALL, `0x16` REVERT, `0x17` FLASH |
| `[3]` | `0x01` | `0x18` HISTORY (bare read + subop `1` `history purge`/`clear`) |
| `[4]` | `0x7c` | `0x22` CARD_LIST, `0x23` CARD_READ, `0x24` CARD_PULL, `0x25` CARD_PUSH, `0x26` CARD_HASH |
| `[5]` | `0x02` | `0x29` CARD_ACTIVATE |
| `[6..12]` | `0x00` | None (all raw NOR, raw NAND, memory peek/poke, sector-dump, shutdown, and C2 verbs are **not routed**) |

### Production Verb Summary

| Command (aliases) | Opcode | Access | Purpose |
| --- | --- | --- | --- |
| `hello` | `0x01` | Read-only | Negotiate session; inspect model, profile geometry, build string, and capability bitmap |
| `status [<0..4>] [--ep0]` | `0x02` | Read-only | Read RAM whiteboard view: `0` summary, `1` history, `2` boot info, `3` flash/plugin legs, `4` build identity |
| `cancel <job_serial>` | `0x03` | Control | Request graceful cancellation of a **detached** job at the next safe unit boundary |
| `ver [<nonce>]` / `ver --ep0` | `0x02`/`0x10` | Read-only | Read baked build identity (view 4) or echo a 32-bit nonce over CDC |
| `info` | `0x11` | Read-only | Boot-cached model, `fw_stock`, card mount state, NF state, mutation qualification |
| `list` (`plugin-list`) | `0x12` | Read-only | List card-root files with 32-byte header sniffing (`zplugin`, `spt`, `image`, `data`) |
| `upload [<name>] --in PATH` | `0x13` | Mutating (card) | Stream `.zplugin`/`.spt` to card root with end-to-end SHA-256 verification |
| `check <name>` (`plugin-check`) | `0x14` | Read-only | Validate plugin metadata, body SHA-256, and live flash preimages (supports `--upload --in PATH`) |
| `install <name>` (`plugin-apply`) | `0x15` | Mutating (flash+NAND) | 3-phase apply of `.zplugin`/`.spt` with private NAND inverse archive (supports `--upload --in PATH`) |
| `revert` | `0x16` | Mutating (flash+NAND) | Restore stock flash from private NAND archive (also `revert ls [--ep0]`, `revert status [--ep0]`) |
| `flash ...` | `0x17` | Read-only / Mutating | Verify decoded packages (`verify`), check raw EG/LI (`--check`), or flash EG/LI/both (default or `--force`) |
| `history` (`plugin-history`, `plugin-status`) | `0x18` | Read-only | Inspect private NAND `SAPHIST2` transaction journal and revertability |
| `history purge` / `history clear` | `0x18` subop 1 | Mutating (NAND history) | Discard private NAND `SAPHIST2` archive without touching NOR flash |
| `card-list` (`ls`) | `0x22` | Read-only | Fast FatFs root listing (includes directories; no header reads) |
| `card-read <name>` (`cat`) | `0x23` | Read-only | Print small card-root text/diagnostic file |
| `pull <name> --out PATH` (`card-pull`, `get`) | `0x24` | Read-only | Copy card-root file (<=128 MiB) to host with IEEE CRC-32 verification and atomic rename |
| `push [<name>] --in PATH` (`card-push`, `recv`) | `0x25` | Mutating (card) | Copy local file (<=128 MiB) to card root with inline IEEE CRC-32 verification |
| `card-hash <name>` (`crc`) | `0x26` | Read-only | On-device IEEE CRC-32 and byte count of a card-root file (zero USB bulk data) |
| `activate <name>` (`card-activate`) | `0x29` | Mutating (card) | Promote staged `.bin` to `SAPPLED.BIN`, parking prior `SAPPLED*.BIN` to `PARK*.BIN` |

---

## 4. Safe Read-Only Workflows

Always start any new session with a read-only inspection pass before changing
state on the card or flash:

```sh
# 1. Confirm model, geometry, build provenance, and production bitmap
sapp hello
sapp ver

# 2. Batch-inspect device readiness, whiteboard summary, and revert journal
sapp batch info --next status 0 --next history

# 3. Inspect storage card root contents
sapp list
sapp card-list
```

Verify key readiness fields before any mutation:
- `hello`: `data.profile.canonical` matches the expected camera model;
  `ver`: `data.dev_extract == false` (production build) and `data.dirty == false`
  for release artifacts.
- `info` / `status 2`: `card_status_name == "mounted"` (for card-backed ops) and
  `mount_state_name == "READY"` (for NAND FTL / history / `install` / `revert` /
  `flash li` / `flash both`).
- `status 0`: `activity_name == "idle"`, `detached == false`.
- `history`: confirm whether the archive is `state=empty` or occupied (`present`
  / `degraded`).

---

## 5. Card Deployment and Payload Update Rules

The camera's boot-card loader enforces strict card formatting and naming rules:

1. **Partition table**: **MBR Entry 0** with FAT32 (`0x0B` / `0x0C`; exFAT is
   live-proven on ZR only; FAT32 is universally proven). The loader has **zero
   GPT support** — a GPT-only card will silently boot normal stock firmware.
2. **Exactly ONE `SAPPLED*.BIN` in partition-1 root**: the loader matches
   `SAPPLED*` and loads the first matching directory entry. A stray
   `SAPPLED.BIN` will shadow `SAPPLED-NEW.BIN`. Always verify with
   `sapp card-list` before rebooting.
3. **Basename length `<= 60` characters**: basenames longer than 60 bytes break
   the card loader's name handling (the payload may load, fail USB
   `SET_ADDRESS`, and fall back to stock). Always keep card-root payload names
   short — `SAPPLED.BIN` is canonical.
4. **Correct slot**: ZR uses CFexpress only (microSD ignored); Z6III uses CFe
   slot 1; Z5II uses **SD slot 2 only** (slot 1 is ignored).

### Safe Field Update of `SAPPLED.BIN`

Never overwrite `SAPPLED.BIN` directly in place. Stage under a temporary `.bin`
name, verify on-device CRC-32, then atomically swap with `activate`:

```sh
# 1. Stage the new build under a short temporary name (<=60 chars, .bin suffix)
sapp push IMG-NEW.BIN --in ./SAPPLED-NEW.BIN

# 2. Independently verify on-card integrity against local CRC-32
sapp card-hash IMG-NEW.BIN

# 3. Promote IMG-NEW.BIN -> SAPPLED.BIN (parks old SAPPLED*.BIN -> PARK.BIN / PARK1.BIN / ...)
sapp activate IMG-NEW.BIN

# 4. Confirm only SAPPLED.BIN (plus PARK*.BIN) is present in the root
sapp card-list
```

If USB disconnects before `activate` returns `FIN`, check `sapp card-list` first
to see whether the rename completed before retrying.

---

## 6. Backup Flow (Card Files vs. Raw NOR/NAND Boundary)

Production builds intentionally restrict the attack/mutation surface by omitting
raw NOR and NAND extraction opcodes (`[6..12]=0x00`). Understand the boundary:

- **What you CAN back up on a production build**:
  - Any file in the storage card root (up to 128 MiB) via `sapp pull`:
    ```sh
    sapp pull SAPPLED.BIN --out ./backup-sappled.bin
    sapp pull MYFILE.BIN --out ./backup-myfile.bin --force
    ```
    `pull` writes to `PATH.part`, verifies byte count and hardware IEEE CRC-32
    against `FIN`, and atomically renames `PATH.part -> PATH`.
  - Current plugin transaction metadata and digests via `sapp history` and
    `sapp status 1`.
- **What REQUIRES a dev-extract build (`dev_extract=1`)**:
  - Full raw NOR backup (`nor-pull 0 0x08000000 --out nor-full.bin` or
    `nor-dump 0 NOR_FULL.BIN`).
  - Full physical NAND backup (`nand-pull <nonce> --out nand-phys.ndp2` or
    `nand-dump`) or logical NISI backup (`nand-lpull <first> <last> --out ...`).

If your workflow requires a full raw flash backup before performing firmware
experiments, temporarily boot a dev-extract image (see
[GUIDE-DEV.md §4–5](GUIDE-DEV.md)), pull and verify your NOR and NAND images,
then switch back to the production build via `push` + `activate`.

---

## 7. Plugin Install, Revert, and History Management

SAPLUGIN v6/v7 files (`.zplugin` or `.spt`, wire magic `"ZPLUGIN\0"`) apply
reversible binary patches to EG (NOR) and/or LI (logical NAND) while keeping a
crash-safe stock inverse archive in private NAND (`SAPHIST2`, LPNs
`0xa740..0xd73f`).

### Standard Install Sequence

```sh
# 1. Confirm archive is empty (install refuses if occupied)
sapp history

# 2. Dry-run validate (metadata gate + body SHA-256 + live preimage CRC-32s)
#    Use --upload --in PATH to stage and check in one session, or check an on-card file.
sapp check --upload --in ./example.zplugin

# 3. Install (runs metadata gate -> grouped precheck -> NAND inverse archive ->
#    SCRATCH-backed write -> SHA-256 readback verify)
sapp install example.zplugin
# Or stage + install in one command:
# sapp install --upload --in ./example.zplugin

# 4. Confirm active archive state
sapp history
```

Key operational facts for `install`:
- **No in-band consent prompt**: target hash matching is the safety gate.
- **Zero writes on validation failure**: metadata or preimage mismatches fail in
  Phase 1 (`detail=2/3/5/6`) before touching NOR or NAND.
- **Crash-safe commit**: once Phase 4 publishes dual-copy `HIST_PREPARED` roots,
  the job runs locally even if USB disconnects (`detached=true`), and each NOR
  unit's stock bytes are backed up to NAND `SCRATCH` before erasing that unit.

### Standard Revert and Crash Recovery

```sh
# Inspect cached history / live summary without touching flash
sapp revert ls --ep0
sapp revert status --ep0

# Restore stock flash from private NAND (requires no storage card)
sapp revert

# Confirm archive returned to state=empty
sapp history
```

**Power-cut crash recovery**: if power fails mid-`install` or mid-`revert`,
**never normal-boot stock MAIN while EG is torn**. Boot directly into
`SAPPLED.BIN` via the camera's service chord, inspect `sapp history` (expect
`state=present|degraded`, `phase=PREPARED|REVERTING`), and run `sapp revert`.
`revert` automatically detects any torn unit (`PLUGIN torn_unit ... scratch=ok`),
restores it from `SCRATCH` (`PLUGIN scratch_restore ... status=ok`), skips
already-stock units, verifies every unit bit-exact, and cleans up to
`state=empty`.

### Purging Revert History (`history purge` / `history clear`)

```sh
sapp history purge
# Equivalent alias:
sapp history clear
```

- Sends opcode `0x18` subop `1`.
- Discards all mapped pages in private NAND `SAPHIST2` (`LPNs 0xa740..0xd73f`),
  returning `HISTORY purge=done discarded=<hex8>`.
- **Zero NOR writes** — does NOT revert flash contents. Once purged, an
  installed plugin can no longer be undone with `sapp revert` (restore stock via
  `sapp flash` instead).

---

## 8. The `flash` Verb Contract (EG, LI, Both, `--check`, `--force`)

`sapp flash` handles both decoded Nikon update packages (`flash verify`) and
raw/member firmware components (`EG` = MAIN AArch64 in NOR `0x160000+`; `LI` =
Linux NISI volume in logical NAND `LPN 0+`).

### Subcommand Matrix

| Command | Wire Subop | Mutates Flash? | Pre-flash Input Verify | Post-flash History Purge | `--upload --in PATH` |
| --- | --- | --- | --- | --- | --- |
| `flash verify <pkg>` | `1` | **No** (read-only) | Package member + aggregate CRC-16 | No | Yes |
| `flash --check eg <file>` | `7` | **No** (read-only) | EG component validation | No | No (card file) |
| `flash --check li <file>` | `8` | **No** (read-only) | LI component validation | No | No (card file) |
| `flash --check both <eg> <li_file>` | `9` | **No** (read-only) | Both EG + LI validation | No | No (card files) |
| `flash eg <file>` | `4` | **Yes** (NOR EG) | **Yes** (single-pass `--check`) | **Yes** (on success) | Yes |
| `flash li <file>` | `5` | **Yes** (NAND LI) | **Yes** (single-pass `--check`) | **Yes** (on success) | Yes |
| `flash both <eg> <li_file>` | `6` | **Yes** (NOR+NAND) | **Yes** (both files first) | **Yes** (on success) | No (`push` first) |
| `flash --force eg <file>` | `10` | **Yes** (NOR EG) | **No** (skipped) | **No** (skipped) | Yes |
| `flash --force li <file>` | `11` | **Yes** (NAND LI) | **No** (skipped) | **No** (skipped) | Yes |
| `flash --force both <eg> <li_file>` | `12` | **Yes** (NOR+NAND) | **No** (skipped) | **No** (skipped) | No (`push` first) |

Rules to remember:
- Bare `sapp flash` (no subcommand) returns `UNAVAILABLE`.
- `--check` and `--force` are mutually exclusive (combining them is a host
  usage error, exit `2`).
- `flash verify` accepts **DECODED Nikon update packages ONLY**. Passing a raw
  `EG*.BIN` or `LI*.BIN` file fails with `ERR flash_verify directory`; use
  `flash --check` for raw/member component files.
- **Default `flash eg|li|both` contract**:
  1. **Verify stage**: reuses the exact `flash --check` validator (non-empty,
     `<128 MiB`, rejects encrypted Nikon packages, verifies AArch64 first word
     for EG and `"NISI"` magic for LI, checks model region size/alignment, and
     validates optional 2-byte big-endian CRC-16 member trailer). If invalid,
     returns `ENGINE_ERROR` with `changed_possible=0` — **nothing is written
     and revert history is untouched**.
  2. **Flash stage**: commits (`detached=true`), erases/programs/readback-verifies
     NOR EG (`0x160000+`, never touching boot danger units `0..10` / `0..21` or
     calibration tail) and/or logical NAND LI (`LPN 0+`). `flash both` executes
     EG (CPU1) and LI (CPU0) in parallel when SMP is available (~247–290 s full
     flash).
  3. **Purge stage**: after a successful write, purges private NAND revert
     history (`SAPHIST2`) to `state=empty` so no stale pre-flash revert archive
     remains.
- **Raw `flash --force eg|li|both` contract**: executes the raw write path
  verbatim — skips pre-flash input validation AND skips post-flash history
  purge. Only use when deliberately bypassing validation or preserving an
  existing history state.

### Stage-Labeled Progress on `stderr`

During `flash eg|li|both` and `flash --force eg|li|both`, `sapp` emits NDJSON
`progress` records on `stderr` carrying `"stage"`, `"status"`, `"pct"`, and
human-readable `"msg"`:

- **Default path (`flash eg|li|both`)**:
  1. `{"t":"progress",...,"stage":"verify","status":"running","pct":0,"input":"EG.BIN","msg":"verifying input EG.BIN"}`
  2. `{"t":"progress",...,"stage":"verify","status":"good","pct":100,"input":"EG.BIN","msg":"verifying input EG.BIN -> good"}`
     (or `"status":"error","msg":"verifying input EG.BIN -> error: <reason>","detail":"<reason>"`)
  3. `{"t":"progress",...,"stage":"flash","status":"running","pct":42,"msg":"flashing progress: 42%"}`
     (for `flash both`, records also include View 3 `li` and `eg` leg objects)
  4. `{"t":"progress",...,"stage":"flash","status":"done","pct":100,"msg":"flash done"}`
  5. `{"t":"progress",...,"stage":"purge","status":"running","pct":0,"msg":"purging revert history"}`
  6. `{"t":"progress",...,"stage":"purge","status":"done","pct":100,"msg":"purge done","discarded":0}`
- **Raw `--force` path (`flash --force eg|li|both`)**: emits only the `flash`
  stage (`"flashing progress: N%"` and `"flash done"`, plus View 3 legs with
  `force: true` for `--force both`). No `verify` or `purge` events are emitted.
- Any stage failure emits `"status":"error","msg":"error: <detail>"`.

### Recommended Production Flash Workflow

```sh
# 1. Stage files onto the card (or use --upload --in PATH for single-file eg/li)
sapp push EG1100.BIN --in ./EG1100.BIN
sapp push LI1100.BIN --in ./LI1100.BIN

# 2. Optional standalone dry-run check (read-only)
sapp flash --check both EG1100.BIN LI1100.BIN

# 3. Flash both (built-in verify + parallel flash + post-success history purge)
sapp flash both EG1100.BIN LI1100.BIN

# 4. Confirm post-flash state
sapp batch status 0 --next history
```

---

## 9. Mutation Protocol, Error Handling, and Recovery

Follow these rules before and during any mutating flash command (`install`,
`revert`, `flash eg|li|both`, `history purge`):

1. **Confirm stable power first**: ensure the camera is on a fully charged
   battery or regulated DC coupler before erasing/programming NOR or NAND.
   Never start a multi-minute `flash` on an unknown or low battery.
2. **Never blind-retry when `in_doubt=true`**: if USB disconnects mid-command
   (`exit=3`, `in_doubt=true`, `retry_safe=false`), the device may still be
   executing a committed detached job. Poll state first:
   ```sh
   sapp status 0 --ep0
   sapp status 3 --ep0   # if flash or install/revert was running
   ```
   Wait until `activity_name == "idle"`, then inspect `sapp history` to confirm
   the exact on-device outcome before deciding whether to `revert` or retry.
3. **Cancelling a running job**:
   - If your own live `sapp` process owns the job: send `SIGINT` (Ctrl-C) or
     `SIGTERM` to that process — `sapp` transmits an in-session `CANCEL`
     automatically.
   - If the owning client died and left a **detached** job running: read the
     nonzero `job_serial` via `sapp status`, then run:
     ```sh
     sapp cancel <job_serial>
     sapp status --ep0   # wait until activity_name == "idle"
     ```
     Cancellation stops at the next safe unit boundary (never mid-erase).
     Note that `cancel` does **not** accept `--ep0` (EP0 is strictly read-only).
4. **Check `changed_possible` on `flash` errors**: a pre-flash verification
   failure reports `changed_possible=0` (safe, untouched media). A mid-flash
   media error reports `changed_possible=1` — do not normal-boot stock MAIN
   until a clean `flash` succeeds.
