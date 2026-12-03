# GUI Integration Guide (`zfc` Subprocess Contract)

End-to-end integration manual for desktop GUI applications controlling a device running `ZFlashCore` (post-SAPLUGIN-v6 production builds).

- **Architecture:** There is **no background daemon**. The GUI invokes the compiled `zfc` CLI binary (`ZFlashCli`) as a subprocess and communicates via line-delimited JSON (NDJSON) on `stdout` and `stderr`, plus process exit codes.
- **Ground truth sources:** `ZFlashCli/{main.go,ops.go,session.go,views.go}`, [payload/client_framed_dispatch.c](../payload/client_framed_dispatch.c), [payload/client_whiteboard.c](../payload/client_whiteboard.c), [payload/sap1_registry.h](../payload/sap1_registry.h).

---

## Naming Conventions

| Component | Name | Notes |
|---|---|---|
| GUI application | **ZFlashKit** | The desktop app you are building. |
| Device payload | **ZFlashCore** | The embedded system running on the device. **Loader constraint:** the payload file on the card MUST be named `SAPPLED*.BIN` — the canonical release artifact is `SAPPLED-ZFLASHCORE-<MODEL>.BIN` (e.g. `SAPPLED-ZFLASHCORE-M1.BIN`) — the boot image loader matches that prefix, and any other name is invisible to it. Basename must stay <= 60 bytes. "ZFlashCore" is the product name; the `SAPPLED` filename prefix is the loader requirement. |
| Host CLI | **`zfc`** | The compiled Go binary your GUI embeds as a subprocess. Distributed as `zfc-darwin-arm64` / `zfc-linux-amd64` / `zfc-windows-amd64.exe`. |
| Plugin wire format | SAPLUGIN (v6 single / v7 bundle) | `"ZPLUGIN\0"` magic; see [SAPLUGIN-SCHEMA.md](./SAPLUGIN-SCHEMA.md). |

## 1. Device Discovery, Transports, and Locking

### 1.1 USB Identity and Endpoints

The device enumerates as USB VID:PID **`1209:0001`** exposing:
1. **USB CDC ACM serial port (bulk IN/OUT):** Carries the framed SAP1 v1 protocol (`HELLO`, commands, streams, sideband `STATUS`/`CANCEL`).
2. **Vendor EP0 / WinUSB status interface (`MI_02`):** Read-only RAM whiteboard snapshots (`bmRequestType=0xc0`, `bRequest=0x53`, `wValue=1`, `wIndex=<view 0..4>`). Never mutates device state and never takes the serial lock.

### 1.2 Per-Platform Port Discovery, Locking, and EP0 Behavior

Every non-EP0 `zfc` invocation acquires an exclusive host lock, opens the serial port, pulses DTR low/high to start a fresh CDC epoch, sends binary `HELLO`, executes its command(s) sequentially, and closes the port and lock on exit.

| Platform | Serial Port Selection (`--tty` or `$SAPP_TTY`) | Host Single-Client Lock (`--lock` or `$SAPP_LOCK`) | EP0 (`--ep0`) Support | In-Session Progress Source |
|---|---|---|---|---|
| **Linux** | Default fallback: `/dev/serial/by-id/usb-1209_0001-if00` | `flock` on `/tmp/zfc-<resolved_tty_basename>.lock` (symlinks resolved so `by-id` and `ttyACM0` share one lock) | **Yes** (usbfs; install `ZFlashCli/99-zfc-usb.rules` once for non-root access). Lone `zfc status` auto-falls back to EP0 when another process holds the lock (unless `--no-ep0`). | Background EP0 poller (`--poll-interval`, default `500ms`) reading view 0 + view 3; falls back to CDC sideband `STATUS` if usbfs unavailable. |
| **macOS** | **Required** (no default). Enumerate `/dev/tty.usbmodem*` or `/dev/cu.usbmodem*` and pass `--tty`. | `flock` on `/tmp/zfc-<resolved_tty_basename>.lock` | **No** (`--ep0` returns `result="UNAVAILABLE"`, `data.available=false`, `exit=0`). | CDC sideband `STATUS` (`5s` default; clamped to `500ms..5s` for `install`, `revert`, `flash both`). |
| **Windows** | **Required** (no default). Enumerate `COMn` (`COM10+` supported; `zfc` prepends `\\.\`). | Exclusive delete-on-close handle `%TEMP%\zfc-COMn.lock` (explicit `--lock` uses `LockFileEx`). | **Yes** via WinUSB `MI_02` GUID `{C2AEA90F-360B-4643-ACFA-0597F439EC54}` (WCID auto-binds). Pass `--tty COMn` alongside `--ep0` if multiple devices are attached. | CDC sideband `STATUS` (leaves WinUSB `MI_02` free so external `--ep0` observers can poll concurrently). |

### 1.3 Useful Global Flags (Must Appear Before the Command)

```text
--tty PATH              Serial port path or COM name (overrides $SAPP_TTY)
--lock PATH             Override lock file path (overrides $SAPP_LOCK)
--connect-timeout D     Wait for lock + open + HELLO (default 5s)
--idle-timeout D        Max time without verified I/O or advancing progress (default 120s)
--timeout D             Total request deadline (default 2h)
--recover-timeout D     Bounded reconnect + STATUS after a failure (default 10s)
--progress-interval D   Minimum interval between stderr progress records (default 1s)
--poll-interval D       Linux EP0 poll period (default 500ms)
--no-progress           Suppress stderr progress records
--no-recover            Disable automatic post-failure reconnect + STATUS probe
--no-ep0                Disable automatic EP0 fallback and in-session EP0 polling
--keep-going            In a batch, continue past exit 1 / exit 5 device refusals
--text                  Send "api 1\n" upgrade first (only for --text-shell builds)
-v                      Emit low-level debug events on stderr
```

Durations accept Go duration strings (`500ms`, `10s`, `5m`) or bare positive seconds (`1.5`).

---

## 2. Subprocess JSON-Lines Protocol (`stdout` / `stderr` / Exit Codes)

Spawn `zfc` with separate pipes for `stdout` and `stderr`, reading both streams concurrently line-by-line (UTF-8 JSON objects, one per `\n`). Never block reading `stdout` until exit without draining `stderr` — long jobs emit progress lines continuously on `stderr`.

### 2.1 `stdout` — Command Result Records (`result`)

Each executed command emits **one** JSON object on `stdout`:

```json
{
  "op": "install",
  "opcode": "0x15",
  "id": 1,
  "result": "OK",
  "code": 0,
  "phase": 8,
  "detail": 0,
  "job": 42,
  "exit": 0,
  "sent": true,
  "in_doubt": false,
  "retry_safe": null,
  "text": "PLUGIN metadata=ok vendor=\"Vendor\" model=\"M1\" firmware=0001000a members=00000001\r\n...\r\nDONE PLUGIN active\r\n"
}
```

| Field | JSON Type | Meaning |
|---|---|---|
| `op` | `string` | Command name (`"ver"`, `"install"`, `"flash both"`, etc.). |
| `opcode` | `string` | Hex SAP1 opcode (`"0x02"`, `"0x15"`, etc.). |
| `id` | `uint16` | 16-bit SAP1 request ID within the session (`1, 2, 3...`; `0` for `hello` or `--ep0`). |
| `result` | `string` | Wire FIN name (`"OK"`, `"BAD_ARGS"`, `"UNSUPPORTED"`, `"BUSY"`, `"ENGINE_ERROR"`, `"CANCELLED"`, `"BAD_PAYLOAD_CRC"`, `"VERSION_E"`, `"STALE"`, `"UNAVAILABLE"`), or local `"EP0"`, `"EP0_ERROR"`, `"NO_FIN"`, `"NOT_SENT"`. |
| `code` | `uint8 \| null` | Numeric SAP1 `FIN` code (`0..9`), or `null` if no FIN arrived / EP0 / local error. |
| `phase` | `uint8 \| null` | Device `enum sap1_activity` (`0..11`) when the worker retired (present on FIN). |
| `detail` | `int32 \| null` | Device `enum patch_error` (`0..15`, or `-1` unpublished) on FIN. |
| `job` | `uint32 \| null` | Device `job_serial` assigned to this command (nonzero for worker jobs). |
| `exit` | `int` | Command exit class (`0, 1, 2, 3, 4, 5, 130`). |
| `error` | `string?` | Short machine error token when `exit != 0` (e.g. `"device_error"`, `"not_advertised"`, `"verify_failed"`, `"link_lost"`, `"timeout"`, `"staging_failed"`). |
| `stage` | `string?` | Sub-stage of failure (`"staging"`, `"idle"`, `"total"`). |
| `msg` | `string?` | Human-readable error detail when `error` is set. |
| `sent` | `bool` | `true` once bytes may have reached the device; `false` guarantees zero device effect. |
| `in_doubt` | `bool` | `true` if a mutating request was sent and ended without a `FIN`. **Never auto-retry.** |
| `retry_safe` | `bool \| null` | `true` when safe to retry blindly (`!sent`, read-only without FIN, consent declined, or EP0); `false` when mutating without FIN; `null` on normal FIN. |
| `window_aborted` | `bool?` | `true` if a raw body transfer window was aborted via DTR epoch teardown. |
| `text` | `string?` | Concatenated UTF-8 `TEXT` frames emitted by the device (CRLF-delimited lines). |
| `data` | `object?` | Structured decoded payload (`status` views, `hello` caps, `upload` `{sha256, name}`, `cancelled` bool on interrupt). |
| `stream` | `object?` | Stream transfer stats for `upload`: `{dir, format, announced, bytes, crc32, end, device}`. |
| `staging` | `result?` | Nested `result` of the automatic `--upload` step on `check`/`install`/`flash`, preserved even if the main action fails. |
| `recovered` | `object?` | Post-failure auto-reconnect probe (`{ok, generation, status, matches_request, job_result}` or `{ok:false, error, msg}`). |

> **Important:** Pre-command errors (CLI usage error, missing local `--in` file, lock timeout, connect/HELLO failure) produce **no stdout line** — they emit a single `{"t":"error", ...}` object on `stderr` and exit non-zero.

### 2.2 `stderr` — Diagnostics and Progress Stream

Every line on `stderr` is a JSON object with a `"t"` discriminator:

| `"t"` | Fields | When Emitted |
|---|---|---|
| `"hello"` | `generation`, `version`, `dev`, `text`, `model`, `build`, `ms` | Once per session immediately after `HELLO` succeeds. |
| `"progress"` | `id`, `op`, `src` (`"ep0"\|"state"\|"host"`), `host_bytes`, `activity`*, `unit`*, `done`*, `total`*, `step_done`*, `step_total`*, `page_errors`*, `mode`*, `li`*, `eg`*, `announced`*, `ms` | At most once per `--progress-interval` whenever counters or leg states change (`*` = present when reported by device). |
| `"error"` | `exit`, `error`, `stage?`, `op?`, `sent` (`false`), `retry_safe?`, `msg`, `not_sent?` | Pre-command usage/local/connect failure (nothing emitted on `stdout`). |
| `"cancel_requested"` | `id`, `op`, `job` | Device acknowledged an in-session sideband `CANCEL`. |
| `"note"` | `msg`, `id?`, `reason?` | Advisory events (e.g. EP0 fallback notice, first `SIGINT` notice). |
| `"exit"` | `exit`, `not_sent` (`string[]`) | Batch stopped early; lists commands that were never sent. |
| `"control_reject"` | `id`, `op`, `rejected_op`, `result` | Device rejected a sideband control frame. |
| `"challenge"` | `id`, `op`, `job`, `challenge`, `origin_op`, `target_crc32` | Unexpected device consent challenge (automatically declined by client). |
| `"debug"` | `event`, ... | Verbose wire/drop traces (only when `-v` is passed). |

**Indeterminate counters:** Whenever `total` or `step_total` equals `4294967295` (`0xFFFFFFFF`), the device has not yet bounded that counter (e.g., during initial metadata/validate scanning) — render an indeterminate/spinner bar rather than `done / 4294967295`.

### 2.3 Process Exit Codes

| Exit Code | Constant | Meaning |
|---:|---|---|
| `0` | `exitOK` | Command(s) succeeded, or local `--ep0` capability reported `UNAVAILABLE`. |
| `1` | `exitDevice` | Device refused/failed (`ENGINE_ERROR`, `BAD_ARGS`, `UNSUPPORTED`, `BUSY`, `STALE`, `UNAVAILABLE`), op `not_advertised`, or host stream verification failed (`verify_failed`). |
| `2` | `exitUsage` | CLI usage error, invalid operand/flag, missing local file, or permission error (`sent: false`, stderr only). |
| `3` | `exitTransport` | USB link lost, framing/protocol error, or missing `FIN` (`NO_FIN`). Check `in_doubt` and `recovered`. |
| `4` | `exitTimeout` | Lock held by another process (`busy`), `no_hello`, `idle`, or `total` timeout expired. |
| `5` | `exitConsent` | Unexpected device confirmation challenge was declined. |
| `130` | `exitInterrupted` | Terminated by `SIGINT` / `SIGTERM`. |

---

## 3. Production Verb Surface

Production builds (`PAYLOAD_DEV_EXTRACT=0`, `hello.data.dev == false`, `ver.data.dev_extract == false`) advertise:
- **Link ops:** `0x01..0x04` (`HELLO`, `STATUS`, `CANCEL`, `CONFIRM`)
- **Core ops:** `0x10..0x18` (`ver`, `info`, `list`, `upload`, `check`, `install`, `revert`, `flash`, `history`)
- **Card ops:** `0x22..0x26`, `0x29` (`card-list`, `card-read`, `pull`, `push`, `card-hash`, `activate`)

Wire `HELLO` bitmap for production builds: bytes `[0]=0x1e, [2]=0xff, [3]=0x01, [4]=0x7c, [5]=0x02` (all remaining bytes `0x00`).

**Developer-only ops** (compiled out on production builds; refused locally by `zfc` with `error: "not_advertised"`, `exit: 1` or by the device with `SAP1_UNSUPPORTED`, `code: 2`): `mem-read`/`mem-write` (`0x20..0x21`), `sector-dump` (`0x27`), `shutdown`/`poweroff` (`0x28`), `nor-*` (`0x30..0x3e`), `nf-*`/`nand-*` (`0x40..0x56`), and `inp-*`/`noc-replay` (`0x60..0x63`).

| Verb | Opcode | Invocation | Mutating | Machine-Parseable Outputs |
|---|---|---|:-:|---|
| `hello` | `0x01` | `zfc hello` | No | `data.{version, dev, text, mutation_policy, max_rx, max_tx, generation, model, build, ops}` |
| `ver` | `0x02` / `0x10` | `zfc ver [--ep0]` or `zfc ver <u32>` | No | Bare: view 4 fields in `data.*` (`git_short`, `inputs_short`, `build_utc`, `dirty`, `model`, `dev_extract`). With `<u32>`: banner in `text` ending with `nonce=XXXXXXXX`. |
| `info` | `0x11` | `zfc info` | No | `text`: `model=... fw_stock=... card=... nf_state=... plugin_check=1 mutation=...` (prefer `status 2` for JSON fields). |
| `list` | `0x12` | `zfc list` | No | `text`: lines `FILE name="<name>" bytes=<dec> kind=<zplugin\|spt\|image\|data\|unknown>`, ending `DONE LIST`. |
| `upload` | `0x13` | `zfc upload [<name>] --in PATH` | Yes (card) | `data.sha256` (64 hex), `data.name` (canonical card basename), `stream.{bytes, crc32}`. |
| `check` | `0x14` | `zfc check <name>` or `zfc check [<name>] --upload --in PATH` | No | `text`: `PLUGIN metadata=ok ...`, `PLUGIN unit=0x... current_crc32=... expected_unit_sha256=...`, `PLUGIN declared_region_sha256=...`, `DONE PLUGIN CHECK`. Optional `staging`. |
| `install` | `0x15` | `zfc install <name>` or `zfc install [<name>] --upload --in PATH` | **Yes** | `text`: `PLUGIN metadata=ok ...`, `PLUGIN plan=apply`, `PLUGIN verify_unit region=... unit=... status=ok`, `DONE PLUGIN active`. Optional `staging`. |
| `revert` | `0x16` | `zfc revert` (`revert ls [--ep0]` = `status 1`; `revert status [--ep0]` = `status 0`) | **Yes** | `text`: `PLUGIN metadata=ok ...`, `[PLUGIN torn_unit ... scratch=ok]`, `PLUGIN plan=revert`, `[PLUGIN scratch_restore ... status=ok]`, `PLUGIN verify_unit ... status=ok`, `DONE PLUGIN REVERT stock`. |
| `history` | `0x18` | `zfc history` | No | `text`: `HISTORY state=<empty\|present\|degraded\|legacy\|orphaned\|unavailable> ... revertable=<yes\|no>` + `MEMBER index=... region=... units=... stock_sha256=... result_sha256=... revertable=<yes\|no>`. |
| `flash` | `0x17` | `zfc flash verify <pkg>`, `zfc flash --check <eg\|li\|both> ...`, `zfc flash <eg\|li\|both> ...` | `eg`/`li`/`both` only | `verify`: `PLAN <ROLE> <name> file_offset=... bytes=... crc16=...` + `DONE FLASH VERIFY ...`. `--check`: `check <name> valid\|invalid ...`. `eg`/`li`/`both`: `FLASH FILE ...` + `DONE FLASH FILE unit=... verified=... failures=...`. Optional `staging` via `--upload` on single-file modes. |
| `card-list` | `0x22` | `zfc card-list` (alias `ls`) | No | `text`: raw root directory entries `d <bytes> <name>` and `- <bytes> <name>` (includes directories; no 32 B content sniffing). |
| `card-read` | `0x23` | `zfc card-read <name>` (alias `cat`) | No | `text`: raw file bytes as `TEXT` + trailing CRLF (plus `data.text_hex` if non-UTF-8; 1 MiB host cap). Use `pull` for binary files. |
| `pull` | `0x24` | `zfc pull <name> --out PATH [--force]` (aliases `card-pull`, `get`) | No | `output` (published path), `stream.{dir:"pull", format:1, announced, bytes, crc32, end:"full", device}`. Up to 128 MiB; host verifies byte count + CRC-32 before renaming `PATH.part -> PATH`. |
| `push` | `0x25` | `zfc push [<name>] --in PATH` (aliases `card-push`, `recv`) | Yes (card) | `stream.{dir:"push", format:1, announced, bytes, crc32, device}`. Up to 128 MiB (incl. 0-byte files); overwrites existing card file; inline stream CRC-32 verified in FIN. |
| `card-hash` | `0x26` | `zfc card-hash <name>` (alias `crc`) | No | `data.byte_count` (`uint32`), `data.crc32` (8-hex lowercase). On-device CRC-32 up to 128 MiB (~14 MB/s, zero USB body transfer). |
| `activate` | `0x29` | `zfc activate <name.bin>` (alias `card-activate`) | Yes (card) | `text`: `ACTIVATE parked=<old> -> <PARK*.BIN>` rows + `ACTIVE SAPPLED.BIN parked=<parked\|none>`. Promotes `.bin` to `SAPPLED.BIN` for next boot via FatFs renames only. |
| `status` | `0x02` | `zfc status [<0..4>] [--ep0]` | No | Decoded view fields in `data.*` + `data.view` + `data.hex` (+ `data.source: "ep0"` on EP0). |
| `cancel` | `0x03` | `zfc cancel <job_serial>` | Yes (control) | `result: "OK"`, `code: 0`, `phase`, `job` (or `STALE`, `code: 8`, `exit: 1`). Does **not** accept `--ep0`. |
| `batch` | — | `zfc batch <cmd1> --next <cmd2> [--next ...]` | Per cmd | One NDJSON `result` per command on `stdout`. |

---

## 4. Whiteboard Status Views (`zfc status <view> [--ep0]`)

All five views are read identically over CDC (`STATUS 0x02`) and EP0 (`--ep0`). Every view includes `data.view` and raw `data.hex`.

### 4.1 View 0 — Summary (48 bytes, Primary Polling View)

Key `data.*` fields returned by `zfc status 0`:

| Field | Type / Values | Polling Usage |
|---|---|---|
| `link` / `link_name` | `0..5`: `text`, `await_hello`, `bound_control`, `body_rx`, `body_tx`, `epoch_fault` | Transport state. |
| `operation` | Hex string (`"0x00"`, `"0x15"`, `"0x16"`, `"0x17"`, ...) | Active or most recent SAP1 opcode. |
| `activity` / `activity_name` | `0=idle`, `1=discovery`, `2=mount`, `3=plan_check`, `4=await_consent`, `5=recheck`, `6=archive_root_io`, `7=target_io`, `8=verify`, `9=transfer`, `10=cleanup`, `11=stopping` | **`activity != 0` means a job is currently running.** |
| `job_serial` | `uint32` (monotonic nonzero per boot) | Target serial for `zfc cancel <job_serial>`. |
| `detached` | `bool` | `true` when an active job's originating CDC epoch has disconnected. |
| `cancel_requested` | `bool` | `true` once `CANCEL` is latched while worker drains to a safe boundary. |
| `archive` / `archive_name` | `0=unknown`, `1=empty`, `2=present`, `3=degraded`, `4=legacy`, `5=orphan` | Quick check for occupied/degraded/empty `SAPHIST2` archive. |
| `durable_phase` / `durable_phase_name` | `0=unobserved`, `1=INTENT`, `2=PREPARED`, `3=ACTIVE`, `4=REVERTING`, `5=CLEANUP` | Durable transaction phase from NAND roots. |
| `result` / `result_name` | `0=unknown_or_running`, `1=success`, `2=failed`, `3=cancelled`, `4=recovery_required` | Outcome of current/last job. |
| `error` | `int32` (`enum patch_error`, `0..15`) | Last job error code. |
| `done` / `total` | `uint32` (`0xFFFFFFFF` = unknown) | Coarse unit progress (e.g. 0..33 units). |
| `step_done` / `step_total` | `uint32` (`0xFFFFFFFF` = unknown) | Sub-unit / byte / page step progress (`progress_unit_name`: `bytes`, `pages`, `transaction_units`, `worker_steps`). |
| `mount_state` / `mount_state_name` | `0=UNKNOWN`, `1=MOUNTING`, `2=READY`, `3=NF_UNAVAILABLE`, `4=FAILED`, `5=INVALID`, `6=DISABLED`, `7=ARENA_UNAVAILABLE` | Private NAND FTL readiness (`READY` required for `install`/`revert`/`history`). |
| `mount_reason` | `uint8` | Sub-reason code when `mount_state != READY`. |

### 4.2 View 1 — Cached Transaction / History Record (416 bytes)

`zfc status 1` (and `zfc revert ls`) decodes the 416-byte `struct patch_whiteboard` into positional arrays matching `payload/client_whiteboard.c` verbatim:

- **`data.u64`** (3 elements):
  - `u64[0]`: `root_generation` (monotonically incremented per dual-copy root publication)
  - `u64[1]`: `applied_generation` (`0` until `HIST_ACTIVE` is reached)
  - `u64[2]`: `applied_utc` (`0` if device clock unavailable)
- **`data.u32`** (14 elements):
  - `u32[0]`: `job_serial`
  - `u32[1]`: `done` (units durably committed in root)
  - `u32[2]`: `total` (total touched units across all members; `0xFFFFFFFF` if unknown)
  - `u32[3]`: `step_done`
  - `u32[4]`: `step_total`
  - `u32[5]`: `error` (cast to signed `int32` for `enum patch_error`)
  - `u32[6]`: `last_verified.region` (`0` if none)
  - `u32[7]`: `last_verified.unit` (`4294967295` / `0xFFFFFFFF` if none)
  - `u32[8]`: `in_flight.region` (`0` if none)
  - `u32[9]`: `in_flight.unit` (**`!= 4294967295` (`0xFFFFFFFF`) proves an armed `in_flight` unit — key crash-recovery indicator**)
  - `u32[10]`: `model` (compat numeric ID: `1=M1`)
  - `u32[11]`: `firmware` (e.g. `0x0001000a`)
  - `u32[12]`: `file_version` (`5` for standalone v5, `4` for v4 bundle)
  - `u32[13]`: `root_version` (`4` for `SAPHIST2` schema 4)
- **`data.u8`** (8 elements):
  - `u8[0]`: `operation` (SAP1 opcode)
  - `u8[1]`: `activity` (`0..11`)
  - `u8[2]`: `archive` (`0=unknown`, `1=empty`, `2=present`, `3=degraded`, `4=legacy`, `5=orphan`)
  - `u8[3]`: `durable_phase` (`0=unobserved`, `1=INTENT`, `2=PREPARED`, `3=ACTIVE`, `4=REVERTING`, `5=CLEANUP`)
  - `u8[4]`: `result` (`0..4`)
  - `u8[5]`: `member_count` (`0..3`)
  - `u8[6]`: `verified_copies` (`2` = healthy dual copy, `1` = degraded single copy)
  - `u8[7]`: `durable_direction` (`0` = apply, `1` = revert)
- **`data.transaction`**: 32-char hex (16-byte transaction ID)
- **`data.forward_sha256`**: 64-char hex (SHA-256 of the installed `.zplugin` file)
- **`data.regions`**: `[[region_u32, units_u32], ...]` (3 entries; active entries are `0 .. u8[5]-1`)
- **`data.name`**: Installed patch card basename (e.g. `"m1-example.zplugin"`)

### 4.3 View 2 — Boot Info (200 bytes)

On production builds, bytes `0..31` are populated (`card_status` / `card_status_name`: `mounted` when `4`; `firmware`: `"Ver.01.10.00"`; `known_mask` bit 0 = firmware, bit 2 = card, bit 3 = NF, bit 4 = boot mount; `stale_mask` bit 0 = firmware stale after NOR write; `mount_state_name`; `boot_mount_state_name`). Bytes `32..199` are zero on non-dev builds.

### 4.4 View 3 — Dual-Leg Flash / Patch Progress (96 bytes)

Populated during `flash both`, `install`, `revert`, and `check`, and also embedded automatically in stderr `progress` records (`mode`, `li`, `eg`) when `active == true`:

- Top-level: `kind_name` (`file_both`, `plugin_apply`, `plugin_revert`, `plugin_check`, ...), `mode_name` (`none`, `parallel`, `sequential`), `active` (`bool`), `touched` (`bool`), `cancel_requested` (`bool`).
- Per leg (`li` = NAND/NISI, `eg` = NOR/MAIN): `state_name` (`idle`, `running`, `done`, `error`, `cancelled`), `phase_name` (`none`, `erase`, `scan`, `blank`, `program`, `compare`, `lwrite`, `lread`, `metadata`, `precheck`, `write`, `verify`), `units_done`, `units_total`, `unit`, `step_done`, `step_total`, `attempt`, `failures`, `result`, `media_error`, `touched`.

### 4.5 View 4 — Build Identity (112 bytes, Returned by Bare `zfc ver`)

`schema` (`1`), `model` (`"M1"`), `profile_name` (`"N"`, `"C2"`, `"shell"`, `"other"`), `git_hash` (40 hex), `git_short`, `inputs_hash` (64 hex), `inputs_short`, `build_utc` (RFC3339 ISO string), `build_utc_epoch` (`uint64`), `dirty` (`bool`), `dev_extract` (`bool`), `text_shell` (`bool`), `wcid` (`bool`).

---

## 5. Full Patch Lifecycle & Measured Timings

### 5.1 Typical GUI Workflow

1. **Connect & refresh state (one connection via `batch`):**
   ```sh
   zfc --keep-going batch ver --next info --next history --next list
   ```
   Read `ver.data` (model/build), `history.text` (empty vs active vs interrupted), and `list.text` (existing `.zplugin`/`.spt` files on card).
2. **Stage a local `.zplugin` (either separate `upload` or compound `--upload`):**
   ```sh
   zfc upload --in /path/to/m1-example.zplugin
   ```
   Or combine stage + check in one session:
   ```sh
   zfc check --upload --in /path/to/m1-example.zplugin
   ```
   Save `result.data.name` (or `result.staging.data.name`) as the canonical card basename for subsequent calls.
3. **Pre-flight check (read-only):**
   ```sh
   zfc check m1-example.zplugin
   ```
   Expect `exit == 0`, `result == "OK"`, and `DONE PLUGIN CHECK` in `text`.
4. **Install (mutating; no consent prompt):**
   ```sh
   zfc install m1-example.zplugin
   ```
   Stream `stderr` `progress` objects to drive the progress bar through `plan_check` -> `archive_root_io` -> `target_io` -> `verify`. Expect `exit == 0`, `DONE PLUGIN active`.
5. **Confirm installed state:**
   ```sh
   zfc batch status 0 --next history
   ```
   Expect `archive_name == "present"`, `durable_phase_name == "ACTIVE"`, `revertable=yes`.
6. **Revert to stock (no card file needed):**
   ```sh
   zfc revert
   ```
   Stream `stderr` `progress` through `plan_check` -> `archive_root_io` -> `target_io` -> `verify` -> `cleanup`. Expect `exit == 0`, `DONE PLUGIN REVERT stock`, and subsequent `history` showing `HISTORY state=empty`.

### 5.2 Measured Timings (M1, 33-Unit M1 v6 Plugin, 1.39 MB / 33,499 Records)

| Operation | Typical Duration | Notes |
|---|---:|---|
| `batch ver --next info --next history --next list` | `< 0.2 s` | Single lock + single `HELLO`. |
| `status <view> --ep0` / `ver --ep0` | `< 5 ms` | Zero-lock USB control read (Linux/Windows). |
| `upload` (1.39 MB v6 `.zplugin`) | `~0.85–1.4 s` | ~1.6–1.8 MB/s sustained (old 3.26 MB v3 measured 1.83 s live). |
| `check` (33 NOR units) | `~5.8 s` | 33 NOR reads + 1 body SHA-256 + hardware CRC-32 preimages + 33 unit SHA-256s (old v3 measured 8.97 s live). |
| `install` (33 NOR units) | `~32 s` | Precheck + batched NAND archive + 33 SCRATCH/NOR units + 33-unit SHA-256 verify (old v3 measured 36.5 s live). |
| `revert` (33 NOR units, full) | `~24 s` | 23.7 s measured live; partial/crash-recovery reverts are faster because already-stock units are skipped. |
| `push` / `pull` (card stream, up to 128 MiB) | `~1.6–1.8 MB/s` push / `~2–3 MB/s` pull | ~0.2 s for ~300 KiB payload; ~50 s to push an 88 MB EG image. |
| `card-hash` / `card-list` / `activate` | `~14 MB/s` / `< 50 ms` / `< 100 ms` | `card-hash` hashes on-device; `activate` is FatFs metadata renames only. |

---

## 6. Flash Lifecycle (`flash verify`, `flash --check`, `flash eg|li|both`)

Keep these three modes strictly distinct in the UI:

1. **Decoded update package verification (`flash verify <pkg>`):**
   - Input MUST be a **decoded Vendor update package** on the CFexpress card using its exact card-root filename (e.g. `PKG_EG.BIN`, `TESTPKG`).
   - Emits `PLAN <ROLE> <name> file_offset=<dec> bytes=<dec> crc16=<hex4>` rows (`VR`, `TOUCH`, `LI`, `EX`, `EG`) and `DONE FLASH VERIFY members=<n> aggregate_crc16=<hex4> ...`.
   - Passing a raw component image (`EG1100.BIN`) fails with `result: "ENGINE_ERROR"`, `code: 4`, `phase: 8`, `detail: 2`, `text: "ERR flash_verify directory\r\n"`.
2. **Raw / member component validation (`flash --check <eg|li|both>`):**
   - Input is one or two raw/member component files on the card (`EG*.BIN`, `LI*.BIN`).
   - Runs synchronously and prints one line per file:
     `check <name> valid form=<member|raw> bytes=<N> units=<U> trailer=<ok|none> crc32=<hex8>`
     or `check <name> invalid <reason>` (`open`, `empty`, `oversize`, `encrypted package`, `li in eg slot`, `bad header`, `size`, `trailer`, `io`).
   - For `--check both`, both files are checked and printed even if the first fails (overall `result: "ENGINE_ERROR"` if either is invalid).
3. **Full component flashing (`flash eg <f>`, `flash li <f>`, `flash both <eg> <li>`):**
   - **Staging on production builds:** Because `push` (`0x25`) is part of the production surface, single-file `flash verify --upload --in PATH`, `flash eg --upload --in PATH`, and `flash li --upload --in PATH` stage and verify automatically over USB in one session (`result.staging` holds the push receipt). For `flash both <eg> <li>`, stage both component files with `zfc push` (or `zfc batch push --in EG1100.BIN --next push --in LI1100.BIN --next flash --check both EG1100.BIN LI1100.BIN`) before running `flash both`.
   - **Duration & progress:** Full M1 `flash both` (~88 MB EG + ~27 MB LI) runs **~290 s live** (silicon-bound NOR + NAND program). Drive two parallel progress bars from stderr `progress` records using `li.units_done / li.units_total` and `eg.units_done / eg.units_total` (plus `li.phase`, `eg.phase`, `mode`: `"parallel"` vs `"sequential"`).
   - Once source scanning completes (`FLASH FILE ...` emitted), the flash job is committed and survives USB disconnect.

### 6.1 Field Payload Update Workflow (`push` → `card-hash` → `activate`)

Production builds support self-updating `SAPPLED.BIN` on the CFexpress card without removing the card:

1. **Stage the new payload binary under a temporary `.bin` name** (up to 128 MiB; ~0.2 s for a ~300 KiB payload):
   ```sh
   zfc push SAPPLED-NEW.BIN --in ./SAPPLED-ZFLASHCORE-M1.BIN
   ```
   `push` verifies the inline stream CRC-32 against FIN (`stream.crc32 == stream.device.crc32`).
2. **(Optional) Re-verify on-card bytes independently:**
   ```sh
   zfc card-hash SAPPLED-NEW.BIN
   ```
   Confirm `data.byte_count` and `data.crc32` match the local file.
3. **Atomically swap to `SAPPLED.BIN` for the next service-chord boot:**
   ```sh
   zfc activate SAPPLED-NEW.BIN
   ```
   The device parks the previous `SAPPLED.BIN` (and any other stray `SAPPLED*.BIN`) in the first free `PARK.BIN` / `PARK1.BIN` / `PARK2.BIN` / ... slot and renames `SAPPLED-NEW.BIN` to `SAPPLED.BIN`, emitting `ACTIVE SAPPLED.BIN parked=<slot|none>`.
4. **If USB disconnects mid-`activate` (`exit: 3`, `in_doubt: true`):** Inspect the root with `zfc card-list` (or `zfc list`) before retrying or rolling back (`zfc activate PARK.BIN`).
5. Prompt the user to power-cycle and service-chord boot into the updated `SAPPLED.BIN`, then confirm the new `git_short` / `inputs_short` with `zfc ver`.

---

## 7. Implementing a Clean GUI Cancel Button

Two distinct cancellation mechanisms exist depending on whether the GUI still owns the running `zfc` process:

### Case A — Cancelling a Live Subprocess Owned by the GUI

1. Send `SIGINT` (POSIX) or `SIGTERM` to the running `zfc` child process.
2. `zfc` logs `{"t":"note","msg":"interrupt: cancelling at the next control boundary..."}` on stderr, learns `job_serial` if not yet cached, and sends an in-session sideband `CANCEL` frame on the foreground request ID.
3. Wait up to `--recover-timeout` (default `10 s`) for `zfc` to emit its final `result` JSON (`exit: 130`, `data.cancelled: true` if the device returned `CANCELLED` FIN).
4. If the child does not exit (or on Windows where sending `SIGINT` to a non-console child is unavailable), terminate the child process and fall through to **Case B**.

### Case B — Cancelling a Detached Job (After Process Kill / Disconnect / GUI Restart)

When an owning `zfc` process dies mid-job, the OS immediately releases the host serial lock while any already-committed job (`install`, `revert`, `flash eg|li|both`) continues running on the device with `detached: true`:

1. Poll `zfc status 0` (or `zfc status 0 --ep0` while any process might hold the tty):
   ```json
   { "activity": 7, "activity_name": "target_io", "detached": true, "job_serial": 25 }
   ```
2. If `activity != 0` and `job_serial != 0`, invoke:
   ```sh
   zfc cancel 25
   ```
   - **Never pass `--ep0` to `cancel`:** EP0 is observe-only; `zfc cancel 25 --ep0` fails locally with `exit: 2`, `sent: false`.
   - **Lock rule:** `zfc cancel` requires the serial lock. If another local `zfc` process still owns the tty, `cancel` waits `--connect-timeout` and exits `4` (`error: "busy"`).
3. Handle both valid outcomes:
   - `result == "OK"` (`exit: 0`): cancel latch is set. Poll `zfc status 0 --ep0` until `activity_name == "idle"` (up to ~0.4 s for an active NOR erase+program to retire safely).
   - `result == "STALE"` (`code: 8`, `exit: 1`): the job already finished before `CANCEL` arrived. Re-query `zfc status 0` and `zfc history` to display the final state.
4. **Post-cancel cleanup for `install`:** A mid-write cancelled `install` stops cleanly on a unit boundary with `history` showing `phase=PREPARED`, `revertable=yes`. Prompt the user to run `zfc revert` to restore stock cleanly (cancelling does not auto-revert).

---

## 8. Error Taxonomy and Handling Matrix

| Failure Class | Exit | Output Stream | `sent` | `in_doubt` / `retry_safe` | GUI Action |
|---|---:|---|:-:|---|---|
| **Host usage / local file / permission** (missing arg, `--upload` without `--in`, bad `--ep0` on `cancel`, missing local file, udev permission) | `2` | **stderr only** (`t:"error"`, **no stdout**) | `false` | `false` / `true` | Bug or invalid user input; fix invocation or file path. Never touched device. |
| **Connect / lock busy / no HELLO** | `4` (or `3` `no_device`) | **stderr only** (`t:"error"`, `stage:"connect"`) | `false` | `false` / `true` | Show disconnected/busy status; safe to retry or poll `status --ep0`. |
| **Operation not advertised** (dev-only op on production build, e.g. `nor-id`, `nand-lstat`, `shutdown`) | `1` | stdout (`result:"NOT_SENT"`, `error:"not_advertised"`) | `false` | `false` / `true` | Disable unsupported feature based on `hello.data.ops`. |
| **Device `BAD_ARGS` (`code=1`)** (e.g. non-`.zplugin`/`.spt` name, bad subop) | `1` | stdout (`code:1`) | `true` | `false` / `null` | Surface validation message; check filename/arguments. |
| **Device `UNAVAILABLE` (`code=9`)** (card unmounted, FTL mount failed, unsupported flash mode) | `1` | stdout (`code:9`) | `true` | `false` / `null` | Check `info`/`status 2` (`card_status`, `mount_state`). |
| **Device `STALE` (`code=8`)** (`cancel` on already-finished job) | `1` | stdout (`code:8`) | `true` | `false` / `null` | Refresh `status`/`history`; job already retired. |
| **Device `BUSY` (`code=3`)** (another job active on device) | `1` | stdout (`code:3`) | `true` | `false` / `null` | Inspect `status 0` (`detached`, `job_serial`, `activity_name`). |
| **Device `ENGINE_ERROR` (`code=4`)** | `1` | stdout (`code:4`, `phase`, `detail`, `text`) | `true` | `false` / `null` | Decode `detail` (see table below) and show `text`. |
| **Link lost / framing / timeout mid-request** (`NO_FIN`) | `3` or `4` | stdout (`result:"NO_FIN"`, `recovered?`) | `true` | **`true` / `false`** (for mutating ops) | **Do NOT retry automatically.** Inspect `recovered` or run `status 0` + `history`. |

### Common `ENGINE_ERROR` (`code=4`) Pairs to Handle Explicitly

| `op` | `phase` (`sap1_activity`) | `detail` (`patch_error`) | Representative `text` | Meaning & GUI Guidance |
|---|---:|---:|---|---|
| `install` | `3` (`plan_check`) | `10` (`PATCH_STATE`) | `ERR PLUGIN history state` | Archive is occupied (active or interrupted patch). Offer **Revert** first. |
| `install` / `check` | `3` (`plan_check`) | `6` (`PATCH_PREIMAGE`) | `ERR PLUGIN record preimage` | Live flash does not match stock preimages (e.g. already patched or wrong firmware). |
| `install` / `check` | `3` (`plan_check`) | `2` (`PATCH_FORMAT`) | `ERR PLUGIN format` | Invalid file or legacy v1–v5 / old-magic file. Prompt user for a regenerated v6 `.zplugin`. |
| `install` / `check` | `3` (`plan_check`) | `3` (`PATCH_TARGET`) | `ERR PLUGIN target` | Patch targets a different vendor/model/firmware. |
| `install` / `check` | `3` (`plan_check`) | `5` (`PATCH_FILE_HASH`) | `ERR PLUGIN table/data hash` | Corrupted `.zplugin` file on card; re-upload. |
| `check` / `install` | `3` (`plan_check`) | `1` (`PATCH_IO`) | `ERR plugin_file` | Named `.zplugin`/`.spt` does not exist on the card root. |
| `upload` | `9` (`transfer`) | `5` (`PATCH_FILE_HASH`) | `ERR upload_integrity` | Wire/card SHA-256 mismatch; retry `upload`. |
| `flash verify` | `8` (`verify`) | `2` (`PATCH_FORMAT`) | `ERR flash_verify directory` | User selected a raw component binary instead of a decoded update package; guide to `flash --check`. |
| `install` / `revert` | `8` (`verify`) | `13` (`PATCH_VERIFY`) | `ERR PLUGIN readback failed_units=...` | Post-write verification failed; inspect `history` and do not normal-boot MAIN. |

---

## 9. Crash-Recovery Awareness (Power Cut Mid-Write)

If device power is lost during `install` or `revert` `target_io`, the device's boot image loader (NOR units 0–10, `< 0x160000`) is untouched, so the user boots back into `SAPPLED.BIN` via the service chord. At boot, `nand_ftl_boot_mount()` + `patch_job_discover()` automatically mount private NAND and populate whiteboard views 0 and 1.

### 9.1 Detecting an Interrupted Transaction on Connect

Check `status 0`, `status 1`, and `history`:

- **Recoverable interrupted write-phase:**
  - `status 0`: `mount_state_name == "READY"`, `archive_name` is `"present"` or `"degraded"`, `durable_phase_name` is `"PREPARED"` or `"REVERTING"`.
  - `status 1`: `u8[2]` in `{2, 3}`, `u8[3]` in `{2, 4}`, `u32[1]` = completed units `done`, and **`u32[9] != 4294967295`** (`in_flight.unit != 0xFFFFFFFF`) indicates an armed unit that may have been torn mid-erase/program.
  - `history`: `HISTORY state=<present|degraded> ... phase=<PREPARED|REVERTING> ... pending_tag=<reg>/<unit> revertable=yes`.
- **Non-recoverable / degraded storage state:**
  - `mount_state_name != "READY"` (e.g. `FAILED` after a rare mid-NAND-page-program power cut) or `archive_name` in `{"orphan", "legacy"}`: disable both Install and Revert, display raw `mount_state_name`/`mount_reason`/`archive_name`, and direct the user to recovery reflashing (`flash eg` / `flash both`).

### 9.2 Required GUI Behavior During Recovery

1. **Disable "Install"** (the device will refuse with `ENGINE_ERROR`, `detail=10`, `ERR PLUGIN history state` without touching flash).
2. **Display a clear warning:** *"An interrupted patch was detected (`phase=PREPARED`, `done=N/M`). Do NOT boot normal device firmware until recovery completes."*
3. **Present a "Recover to Stock" action** that runs `zfc revert`.
4. **Parse and surface observable `SCRATCH` proof lines from `revert`'s `result.text`:**
   - `PLUGIN torn_unit region=XXXXXXXX unit=XXXXXXXX ordinal=XXXXXXXX scratch=ok` — confirms a genuinely torn NOR unit was detected and its `SCRATCH` backup verified SHA-256 intact.
   - `PLUGIN scratch_restore region=XXXXXXXX unit=XXXXXXXX ordinal=XXXXXXXX status=ok` — confirms the torn unit was erased and restored from `SCRATCH`.
   - `PLUGIN verify_unit region=XXXXXXXX unit=XXXXXXXX status=ok` — confirms post-restore SHA-256 readback equals stock for every unit.
   - `DONE PLUGIN REVERT stock` — confirms bit-exact stock restoration and empty archive (`state=empty`).
   *(If power dropped on a clean unit boundary rather than mid-NOR-erase, `PLUGIN torn_unit` / `PLUGIN scratch_restore` will not appear; `zfc revert` still skips already-stock units, reverts patched units, and finishes with `DONE PLUGIN REVERT stock`.)*

---

## 10. Efficient Multi-Query Refresh with `batch`

Use `batch` to fetch multiple read-only views in one lock acquisition and one `HELLO` handshake:

```sh
zfc --keep-going batch ver --next info --next history --next list
```

This returns 4 NDJSON lines on `stdout` in order (`id: 1, 2, 3, 4`). Using `--keep-going` ensures that if the CFexpress card is absent (`list` returns `UNAVAILABLE`, `exit: 1`), the GUI still receives `ver`, `info`, and `history` in the same round trip.

> **Separator rule (greedy-operand trap):** Always place `--next` (or `+`) immediately after each command's operands. Omitting it causes commands with optional operands (like `ver`) to swallow the next verb name:
> ```sh
> # WRONG — "info" is parsed as ver's optional u32:echo_nonce -> exit=2 usage error
> zfc batch ver info --next history
>
> # CORRECT
> zfc batch ver --next info --next history
> ```
