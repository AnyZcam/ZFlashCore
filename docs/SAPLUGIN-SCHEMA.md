# SAPLUGIN Wire-Format Specification (v6 Single-Member / v7 Bundle)

Authoritative binary specification for on-card `.zplugin` / `.spt` files as implemented in the current tree:

- Device parser and region catalog: [payload/sappatch.h](../payload/sappatch.h), [payload/sappatch.c](../payload/sappatch.c), [payload/patch_bundle.h](../payload/patch_bundle.h), [payload/patch_bundle.c](../payload/patch_bundle.c), [payload/patch_regions.c](../payload/patch_regions.c)
- NAND transaction journal compatibility: [payload/history_mixed.c](../payload/history_mixed.c)
- Host generator and offline verifier: [host/mksappatch.py](../host/mksappatch.py)

---

## 1. Binary Conventions

- **Byte order:** All multi-byte integers are unsigned little-endian (`#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__` is a compile error in `payload/sappatch.h`).
- **Wire magic (`PATCH_MAGIC`):** Exact 8-byte ASCII `"ZPLUGIN\0"` (`5a 50 4c 55 47 49 4e 00`, including terminating NUL) at offset `0` of both single-member v6 headers and multi-member v7 envelopes. Legacy `"SAPATCH\0"` files are rejected unconditionally at Gate 0 (`PATCH_FORMAT`).
- **Card filenames:** Host tooling emits `.zplugin` by default. Device admission (`client_basename()`) accepts UTF-8 FatFs root basenames of 1–255 bytes ending in `.zplugin` or `.spt` (case-insensitive), containing no NUL, control characters, or FatFs-illegal characters (`/\:*?"<>|`), and no leading space or trailing space/period.
- **CRC-32 (`original_crc32`, `result_crc32`):** IEEE 802.3 / ISO-HDLC CRC-32 (reflected polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, final XOR `0xFFFFFFFF`).
  - Device: `crc32_update(UINT32_MAX, buf, len) ^ UINT32_MAX` (dispatches to ARMv8 `FEAT_CRC32` via `crc32_accel_update()` when available).
  - Python: `zlib.crc32(data) & 0xFFFFFFFF`.
- **SHA-256 (`package`, `original`, `result`, `body`):** Raw 32-byte FIPS 180-4 digest.
- **Identity strings (`vendor[32]`, `model[32]`):** Validated by `patch_id_string_valid(s, 32)`:
  - Non-empty (`s[0] != '\0'`), NUL-terminated strictly before byte 32 (max 31 ASCII characters).
  - Every character before the first NUL is printable ASCII `0x20..0x7E` excluding double-quote `"` (`0x22`).
  - Every byte after the first NUL up to index 31 MUST be `0x00`.

---

## 2. Single-Member Format: SAPLUGIN v6 (`PATCH_FORMAT_V6 = 6`)

### 2.1 File Layout

```text
Offset                 Length               Section
───────────────────────────────────────────────────────────────────────────────
0                      256                  struct patch_header  (v6)
256  (= table)         count * 32           struct patch_record[count]
data (= 256+count*32)  file_bytes - data    Concatenated replacement literals
───────────────────────────────────────────────────────────────────────────────
Total file size == file_bytes
```

The `body[32]` SHA-256 covers the entire byte range `[table .. file_bytes)` (both the record table and all replacement literals).

### 2.2 Header Layout (`struct patch_header`, 256 bytes)

C definition (`payload/sappatch.h`):

```c
#define PATCH_MAGIC      "ZPLUGIN" /* 8-byte wire magic incl. NUL (5a 50 4c 55 47 49 4e 00) */
#define PATCH_FORMAT_V6  6u
#define PATCH_VENDOR_MAX 32u
#define PATCH_MODEL_MAX  32u

struct patch_header {
    uint8_t  magic[8];
    uint16_t version, header_bytes, record_bytes, reserved;
    uint32_t count, region, firmware, flags;
    char     vendor[PATCH_VENDOR_MAX];
    char     model[PATCH_MODEL_MAX];
    uint64_t region_bytes, table, data, file_bytes;
    uint8_t  package[32], original[32], result[32], body[32];
};

_Static_assert(sizeof(struct patch_header) == 256 &&
               offsetof(struct patch_header, vendor) == 32 &&
               offsetof(struct patch_header, model) == 64 &&
               offsetof(struct patch_header, region_bytes) == 96 &&
               offsetof(struct patch_header, package) == 128 &&
               offsetof(struct patch_header, body) == 224,
               "SAPLUGIN v6 header");
```

Python `struct` format (`host/mksappatch.py`): `struct.Struct("<8s4H4I32s32s4Q32s32s32s32s")`.

| Offset | Size | Type | Field | Constraints / Semantics |
|---:|---:|---|---|---|
| `0` | 8 | `uint8_t[8]` | `magic` | Exact ASCII `"ZPLUGIN\0"` (`5a 50 4c 55 47 49 4e 00`). |
| `8` | 2 | `uint16_t` | `version` | Must be `6` (`PATCH_FORMAT_V6`). |
| `10` | 2 | `uint16_t` | `header_bytes` | Must be `256`. |
| `12` | 2 | `uint16_t` | `record_bytes` | Must be `32`. |
| `14` | 2 | `uint16_t` | `reserved` | Must be `0`. |
| `16` | 4 | `uint32_t` | `count` | Number of records in table (`0` allowed iff `file_bytes == data == 256`). |
| `20` | 4 | `uint32_t` | `region` | Organizational target region ID (`1=PATCH_EG`, `2=PATCH_NISI`). |
| `24` | 4 | `uint32_t` | `firmware` | Stock firmware version: `(major << 16) \| minor_decimal` (e.g. `0x0001000a` for C1.10). |
| `28` | 4 | `uint32_t` | `flags` | Must be `0`. |
| `32` | 32 | `char[32]` | `vendor` | Zero-padded ASCII vendor string (e.g. `"Nikon"`). Checked at Gate 0. |
| `64` | 32 | `char[32]` | `model` | Zero-padded ASCII model string (e.g. `"ZR"`, `"Z8"`, `"Z6III"`). Checked at Gate 0. |
| `96` | 8 | `uint64_t` | `region_bytes` | Length of target region in bytes (`1 <= region_bytes <= catalog_region.length`). |
| `104` | 8 | `uint64_t` | `table` | Byte offset of record table within this member. Must be `256`. |
| `112` | 8 | `uint64_t` | `data` | Byte offset of literal stream within this member. Must be `256 + count * 32`. |
| `120` | 8 | `uint64_t` | `file_bytes` | Total byte length of this member. Must equal actual file/member byte size. |
| `128` | 32 | `uint8_t[32]` | `package` | Informational SHA-256 of the source vendor firmware package (zeroes allowed). Never a refusal gate. |
| `160` | 32 | `uint8_t[32]` | `original` | SHA-256 of the full stock region (`region_bytes`). Recorded in `SAPHIST2` member manifest. |
| `192` | 32 | `uint8_t[32]` | `result` | SHA-256 of the full patched region (`region_bytes`). Recorded in `SAPHIST2` member manifest. |
| `224` | 32 | `uint8_t[32]` | `body` | **SHA-256 over member bytes `[table .. file_bytes)`** (record table + literals). Primary file integrity proof. |

Additional structural constraints enforced at Gate 0 (`patch_header_metadata_check`):
- `data <= file_size`
- `count <= file_size - data` (every record has at least 1 literal byte)
- `file_size - data <= region_bytes` (total literal bytes cannot exceed target region size)

### 2.3 Record Layout (`struct patch_record`, 32 bytes)

C definition (`payload/sappatch.h`):

```c
struct patch_record {
    uint32_t region, length;
    uint64_t offset, data;
    uint32_t original_crc32, result_crc32;
};

_Static_assert(sizeof(struct patch_record) == 32 &&
               offsetof(struct patch_record, original_crc32) == 24 &&
               offsetof(struct patch_record, result_crc32) == 28,
               "SAPLUGIN v6 record");
```

Python `struct` format (`host/mksappatch.py`): `struct.Struct("<IIQQII")`.

| Offset | Size | Type | Field | Constraints / Semantics |
|---:|---:|---|---|---|
| `0` | 4 | `uint32_t` | `region` | Must equal `header.region`. |
| `4` | 4 | `uint32_t` | `length` | Byte length of this replacement span (`length >= 1`). May cross erase-unit/page boundaries. |
| `8` | 8 | `uint64_t` | `offset` | Byte offset within target region (`offset + length <= header.region_bytes`). |
| `16` | 8 | `uint64_t` | `data` | Byte offset of replacement literal within this member (`>= header.data`). |
| `24` | 4 | `uint32_t` | `original_crc32` | IEEE CRC-32 of original target flash bytes `[offset .. offset + length)`. |
| `28` | 4 | `uint32_t` | `result_crc32` | IEEE CRC-32 of replacement literal bytes `[data .. data + length)`. |

Record-table ordering and packing invariants:
1. `record[i].region == header.region` and `record[i].length > 0`.
2. Non-overlapping sorted region offsets: `record[i].offset >= record[i-1].offset + record[i-1].length` (device check, `PATCH_ORDER`). The host writer/verifier (`mksappatch.py`) additionally requires maximal changed runs (`record[i].offset > record[i-1].offset + record[i-1].length` and no byte where `original == literal`).
3. Contiguous, gapless literal stream: `record[0].data == header.data`, `record[i].data == record[i-1].data + record[i-1].length`, and after the final record `cursor == header.file_bytes`.

### 2.4 Integrity Split (SHA-256 Body + CRC-32 Records)

SAPLUGIN v6 separates bulk integrity from per-record target verification:

- **File-level cryptographic integrity:** `header.body[32]` is a single streaming SHA-256 over the entire record table plus all replacement literal bytes. Once `body[32]` verifies, individual literals are not re-hashed per record on device.
- **Target-level preimage localization:** Each record stores 4-byte `original_crc32` (and `result_crc32` for offline verification). During `check` and `install` Phase 1 precheck, the device verifies live flash preimages with hardware `FEAT_CRC32` in 64-record I-cached batches (`2,048 B` stack).
- **Post-write cryptographic verification:** `install` and `revert` Phase 3 re-read every touched erase unit / logical page and verify full-unit SHA-256 against the unit stock/result digests stored in the `SAPHIST2` directory.

Switching records from 88 bytes (two 32-byte SHA-256 digests) to 32 bytes (two 4-byte CRC-32s) reduces record size by 63.6% and cuts a real 33,499-record ZR Fenestra artifact from `3,262,901 B` (v3) to `1,386,957 B` (v5/v6, `-57.5%`).

---

## 3. Multi-Member Bundle Format: SAPLUGIN v7 (`PATCH_FORMAT_V7 = 7`)

A v7 file combines up to `PATCH_MAX_MEMBERS = 3` independently generated v6 members (for example, `nor-eg` + `nand-nisi`) into a single atomic card file and single `SAPHIST2` transaction.

### 3.1 File Layout

```text
Offset                     Length                Section
───────────────────────────────────────────────────────────────────────────────
0                          128                   struct patch_envelope (v7)
128                        count * 24            struct patch_entry[count]
entries[0].offset          entries[0].bytes      Standalone SAPLUGIN v6 member 0
entries[1].offset          entries[1].bytes      Standalone SAPLUGIN v6 member 1
...                        ...                   ...
───────────────────────────────────────────────────────────────────────────────
Total file size == envelope.bytes
```

The `envelope.body[32]` SHA-256 covers bytes `[128 .. envelope.bytes)` — the entire `patch_entry` directory plus every byte of every embedded v6 member.

### 3.2 Envelope Layout (`struct patch_envelope`, 128 bytes)

C definition (`payload/patch_bundle.h`):

```c
#define PATCH_FORMAT_V7   7u
#define PATCH_MAX_MEMBERS 3u

struct patch_envelope {
    uint8_t  magic[8];
    uint16_t version, header_bytes, entry_bytes, reserved;
    uint32_t firmware, count;
    uint64_t bytes;
    char     vendor[PATCH_VENDOR_MAX];
    char     model[PATCH_MODEL_MAX];
    uint8_t  body[32];
};

struct patch_entry {
    uint32_t region, flags;
    uint64_t offset, bytes;
};

_Static_assert(sizeof(struct patch_envelope) == 128 &&
               offsetof(struct patch_envelope, vendor) == 32 &&
               offsetof(struct patch_envelope, model) == 64 &&
               offsetof(struct patch_envelope, body) == 96 &&
               sizeof(struct patch_entry) == 24, "SAPLUGIN v7");
```

Python `struct` formats (`host/mksappatch.py`):
- Envelope: `struct.Struct("<8s4HIIQ32s32s32s")` (128 bytes)
- Directory entry: `struct.Struct("<IIQQ")` (24 bytes)

| Offset | Size | Type | Field | Constraints / Semantics |
|---:|---:|---|---|---|
| `0` | 8 | `uint8_t[8]` | `magic` | Exact ASCII `"ZPLUGIN\0"` (`5a 50 4c 55 47 49 4e 00`). |
| `8` | 2 | `uint16_t` | `version` | Must be `7` (`PATCH_FORMAT_V7`). |
| `10` | 2 | `uint16_t` | `header_bytes` | Must be `128`. |
| `12` | 2 | `uint16_t` | `entry_bytes` | Must be `24`. |
| `14` | 2 | `uint16_t` | `reserved` | Must be `0`. |
| `16` | 4 | `uint32_t` | `firmware` | Stock firmware version; must match device and every member. |
| `20` | 4 | `uint32_t` | `count` | Number of members (`1 <= count <= 3`). |
| `24` | 8 | `uint64_t` | `bytes` | Total bundle file size in bytes. Must equal actual file size. |
| `32` | 32 | `char[32]` | `vendor` | Zero-padded ASCII vendor string; must match device and every member. |
| `64` | 32 | `char[32]` | `model` | Zero-padded ASCII model string; must match device and every member. |
| `96` | 32 | `uint8_t[32]` | `body` | **SHA-256 over bundle bytes `[128 .. bytes)`** (directory + all member blobs). |

### 3.3 Directory Entry Layout (`struct patch_entry`, 24 bytes)

| Offset | Size | Type | Field | Constraints / Semantics |
|---:|---:|---|---|---|
| `0` | 4 | `uint32_t` | `region` | Region ID of this member. Strictly increasing across entries (`entry[i].region > entry[i-1].region`). |
| `4` | 4 | `uint32_t` | `flags` | Must be `0`. |
| `8` | 8 | `uint64_t` | `offset` | Byte offset of member blob in bundle file (`entry[0].offset == 128 + 24*count`; contiguous). |
| `16` | 8 | `uint64_t` | `bytes` | Byte length of member blob (`>= 256`; must equal member's `header.file_bytes`). |

Embedded member rules (`payload/patch_bundle.c`):
- Each member blob is read through a sub-reader (`member_read`) starting at `entry.offset`, so each member's internal `table`, `data`, `file_bytes`, and `record.data` fields remain **member-relative** (starting at `0`) and identical to the standalone v6 file.
- Every member must pass `patch_header_metadata_check()` as a valid **v6** member (`magic == "ZPLUGIN\0"`, `version == 6`) with `member.header.region == entry.region` and identical `vendor`, `model`, and `firmware` to the envelope.
- During `patch_bundle_verify_body()`, a v7 bundle authenticates all directory entries and all embedded member blobs in ONE streaming SHA-256 pass against `envelope.body[32]` (and optionally computes full-file SHA-256 in the same pass via `patch_hash_dual()`), then walks each member's record table in 64-record batches without re-hashing each member's `header.body[32]`.

---

## 4. Region Catalog and Model Identifiers

### 4.1 Region IDs

| Symbolic Constant | Host CLI Name (`mksappatch.py`) | Wire `region` (`u32`) | Target Medium |
|---|---|---:|---|
| `PATCH_EG` | `nor-eg` | `0x00000001` (`1`) | External SPI NOR (MAIN firmware) |
| `PATCH_NISI` | `nand-nisi` | `0x00000002` (`2`) | Logical NAND FTL (NISI volume, LPN 0+) |
| *(host enum only)* | `dram-post-load` | `0x00000003` (`3`) | Not in device flash region catalog |
| *(retired in `a162a31`)* | `nor-test-885` | `0x80000001` | Retired legacy ZR qualification unit 885 (now inside protected tail `u800..1023`) |

### 4.2 Device Region Catalog (`payload/patch_regions.c`)

| Model | Vendor | `firmware` (`u32`) | Region | Base Offset | Length (bytes) | Unit Size | Stock Region SHA-256 |
|---|---|---:|---|---:|---:|---:|---|
| `ZR` | `Nikon` | `0x0001000a` (C1.10) | `PATCH_EG` (`1`) | `0x00160000` | `88,157,349` (`0x5412ca5`) | `0x20000` (128 KiB) | `606d6116dc8e1560fb1608743a18840e0f7ab2617d11bcf02af025405aca1542` |
| `ZR` | `Nikon` | `0x0001000a` (C1.10) | `PATCH_NISI` (`2`) | `0x00000000` | `27,377,664` (`0x1a1c000`) | `0x800` (2 KiB) | `45e3ff244a8c70357c08c9ca9e6d9332da70dd62259d70e5bbc0195f5ea31ffb` |
| `Z8` | `Nikon` | `0x0003000b` (C3.11) | `PATCH_EG` (`1`) | `0x00160000` | `81,807,709` (`0x4e0495d`) | `0x10000` (64 KiB) | `2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853` |
| `Z8` | `Nikon` | `0x0003000b` (C3.11) | `PATCH_NISI` (`2`) | `0x00000000` | `15,822,848` (`0x0f17000`) | `0x800` (2 KiB) | `6da6352bec6b7a8686893f217c8c4bc7a3ca394ff9b781078885efa8a93b9925` |
| `Z6III` | `Nikon` | `0x00020000` (C2.00) | `PATCH_EG` (`1`) | `0x00160000` | `88,830,365` (`0x54b719d`) | `0x20000` (128 KiB) | `17839bc16165b28e2043cee5ddd50cfd64020688118530b78fd146ddaa68059e` |
| `Z6III` | `Nikon` | `0x00020000` (C2.00) | `PATCH_NISI` (`2`) | `0x00000000` | `27,389,952` (`0x1a1f000`) | `0x800` (2 KiB) | `56a14be8dbc941e820348a5f08ffe407086ef57c51686b011ad57d2e00181aec` |
| `Zf` | `Nikon` | `0x00030001` (C3.01) | `PATCH_EG` (`1`) | `0x00160000` | `79,144,341` (`0x4b7a595`) | `0x10000` (64 KiB) | `6891edd22d9a40042e4718480d29082682bbd12aea172c51f4f164b97f74fe08` |
| `Zf` | `Nikon` | `0x00030001` (C3.01) | `PATCH_NISI` (`2`) | `0x00000000` | `27,254,784` (`0x19fe000`) | `0x800` (2 KiB) | `6ea43cbefdb0fb783875a5da428e7b125216ed7f2d399369bcca59e29dcca770` |
| `Z5II` | `Nikon` | `0x0001000a` (C1.10) | `PATCH_EG` (`1`) | `0x00160000` | `80,050,549` (`0x4c57975`) | `0x10000` (64 KiB) | `88cf8cff4db6f6627c3f988b51284049a0b4f4a6e11ed9af26ba881fe7ab4124` |
| `Z5II` | `Nikon` | `0x0001000a` (C1.10) | `PATCH_NISI` (`2`) | `0x00000000` | `27,379,712` (`0x1a1c800`) | `0x800` (2 KiB) | `953fa91c76cc8376e84eaecf8a90dd557c6325fa2038c77e9e3dd71b608d04bf` |
| `Z9` | `Nikon` | `0x0005001e` (C5.30) | `PATCH_EG` (`1`) | `0x00160000` | `81,823,629` (`0x4e0878d`) | `0x20000` (128 KiB) | `e65e4726c34ea60716ec6c74f18dd502c7d194faa2247cacc0a33e344721add7` |
| `Z9` | `Nikon` | `0x0005001e` (C5.30) | `PATCH_NISI` (`2`) | `0x00000000` | `17,940,480` (`0x111c000`) | `0x800` (2 KiB) | `425f7621fe54da5dd426bcbd9c0e720ea7a75945834f056894a449998cca64d5` |
| `Z50II` | `Nikon` | `0x00010003` (C1.03) | `PATCH_EG` (`1`) | `0x00160000` | `80,017,781` (`0x4c4f975`) | `0x10000` (64 KiB) | `824b1cfbaca58e29351bf997eb385bc04eb84da8006074968dff5764dd7ef7a8` |
| `Z50II` | `Nikon` | `0x00010003` (C1.03) | `PATCH_NISI` (`2`) | `0x00000000` | `27,379,712` (`0x1a1c800`) | `0x800` (2 KiB) | `6ed5d8ceb398290c82b41528f4f2cf670330cb72ded000d8f61aaedf963f5643` |

### 4.3 Compatibility Model IDs (`patch_model_compat_id`)

SAPLUGIN v6/v7 wire headers carry ASCII `model[32]` strings instead of numeric model IDs. Internally, `SAPHIST2` roots and whiteboard view 1 also populate a legacy numeric compatibility field derived by `patch_model_compat_id()` (`payload/sappatch.c`):

| `model` string | Numeric ID |
|---|---:|
| `"ZR"` | `1` |
| `"Z8"` | `2` |
| `"Z6III"` | `3` |
| `"Zf"` | `4` |
| `"Z5II"` | `5` |
| `"Z50II"` | `6` |
| `"Z9"` | `7` |
| *(other)* | `0` |

---

## 5. Device Validation Pipeline and Error Codes

When `check` (`0x14`) or `install` (`0x15`) opens a card file, validation proceeds in strict stages:

1. **Gate 0 — Metadata Gate (`patch_bundle_metadata_check`):**
   - Reads only the 128-byte envelope (or 256-byte v6 header) and directory entries.
   - Verifies `magic == "ZPLUGIN\0"`, `version` is `6` (single-member) or `7` (bundle), struct sizes/reserved/flags, ASCII identity string validity, file-size bounds, and exact match against `patch_device_identity()` (`vendor`, `model`, `firmware`).
   - Does **not** gate on `package[32]`, does **not** hash the body, and does **not** touch target flash.
   - Emits `PLUGIN metadata=ok vendor="..." model="..." firmware=XXXXXXXX members=XXXXXXXX` (or `PLUGIN metadata=fail error=<name>`).
2. **Body + Layout Validation (`patch_bundle_verify_body`):**
   - Resolves each member's `patch_find_region(region, firmware)` and validates `1 <= region_bytes <= catalog.length`.
   - Authenticates the file body in ONE streaming SHA-256 pass (`header.body` for v6, `envelope.body` for v7).
   - Walks the record table in 64-record batches to verify ordering, region bounds, literal cursor packing, touched-unit count, and inverse archive sizing.
3. **Target Precheck (Phase 1):**
   - Reads every touched NOR erase unit / logical NAND page from live flash.
   - Verifies every record's `original_crc32` against live flash bytes using hardware `FEAT_CRC32`.
   - On `check`: overlays literals in RAM and reports each unit's `current_crc32` and `expected_unit_sha256`.
   - On `install`: proceeds to `BEGIN_TX` (inverse archive staging in private NAND) -> Phase 2 (`WRITE_PHASE`) -> Phase 3 (`VERIFY_PHASE`, full-unit SHA-256 readback).

### `enum patch_error` Detail Codes (`payload/sappatch.h` / `payload/sappatch.c`)

These values are returned in SAP1 `FIN.detail` (signed `i32`) and printed as `ERR PLUGIN <name>`:

| Code | Constant | `patch_error_name()` | Meaning |
|---:|---|---|---|
| `0` | `PATCH_OK` | `ok` | Success |
| `1` | `PATCH_IO` | `read` | Card open/read, NOR, or NAND I/O failure |
| `2` | `PATCH_FORMAT` | `format` | Bad magic (incl. old `"SAPATCH\0"`), unsupported version (incl. v1–v5), wrong header/record size, non-zero reserved/flags, bad bounds |
| `3` | `PATCH_TARGET` | `target` | Vendor/model/firmware mismatch, unknown region ID, or `region_bytes` exceeds catalog extent |
| `4` | `PATCH_ORDER` | `record order` | Unsorted/overlapping records, zero-length record, bad record `region`, or non-contiguous `data` offset |
| `5` | `PATCH_FILE_HASH` | `table/data hash` | `body[32]` SHA-256 mismatch (corrupt `.zplugin` or upload stream SHA-256 mismatch) |
| `6` | `PATCH_PREIMAGE` | `record preimage` | Live flash preimage CRC-32 mismatch (e.g. target already patched or unexpected stock state) |
| `7` | `PATCH_LITERAL` | `literal hash` | Legacy/reserved literal-hash error code (not emitted by v6 single-body-hash path) |
| `8` | `PATCH_BASE` | `installed hash` | Whole-region base hash mismatch |
| `9` | `PATCH_RESULT` | `result hash` | Whole-region result hash mismatch |
| `10` | `PATCH_STATE` | `history state` | Archive occupied on `install`, empty/legacy/orphaned on `revert`, or directory conflict on `upload` |
| `11` | `PATCH_SPACE` | `history capacity` | Inverse archive + directory exceeds private NAND history arena capacity |
| `12` | `PATCH_CONFIRM` | `confirmation` | Scratch-trial confirmation token mismatch or timeout |
| `13` | `PATCH_VERIFY` | `readback` | Post-write unit SHA-256 verification or inverse archive digest mismatch |
| `14` | `PATCH_UNAVAILABLE` | `unavailable` | Requested mutation/subsystem disabled or unavailable in this build |
| `15` | `PATCH_CANCELLED` | `cancelled` | Cancelled by host `CANCEL` or link disconnect before commit |

---

## 6. Format Version History

| Version | Magic (bytes `0..7`) | Role | Header / Envelope Size | Record / Entry Size | Target Identity | Per-Record Integrity | Body Integrity | Current Device Support |
|---:|---|---|---:|---:|---|---|---|---|
| **v1** | `"SAPATCH\0"` | Single-member | 192 B (`package` @ 64) | 88 B | `uint16_t model` + `uint32_t firmware` | 2 × 32 B SHA-256 | 32 B SHA-256 (`body`) | **Rejected** at Gate 0 (`PATCH_FORMAT`) |
| **v2** | `"SAPATCH\0"` | Bundle envelope | 64 B (`body` @ 32) | 24 B | `uint16_t model` + `uint32_t firmware` | Wraps v1 members | 32 B SHA-256 (`body`) | **Rejected** at Gate 0 (`PATCH_FORMAT`) |
| **v3** | `"SAPATCH\0"` | Single-member | 256 B (`vendor` @ 32, `model` @ 64, `package` @ 128) | 88 B | `char vendor[32]` + `char model[32]` + `uint32_t firmware` | 2 × 32 B SHA-256 | 32 B SHA-256 (`body`) | **Rejected** at Gate 0 (`PATCH_FORMAT`) |
| **v4** | `"SAPATCH\0"` | Bundle envelope | 128 B (`vendor` @ 32, `model` @ 64, `body` @ 96) | 24 B | `char vendor[32]` + `char model[32]` + `uint32_t firmware` | Wraps v3/v5 members | 32 B SHA-256 (`body`) | **Rejected** at Gate 0 (`PATCH_FORMAT`) |
| **v5** | `"SAPATCH\0"` | Single-member | 256 B (`vendor` @ 32, `model` @ 64, `package` @ 128) | 32 B | `char vendor[32]` + `char model[32]` + `uint32_t firmware` | 2 × 4 B IEEE CRC-32 | 32 B SHA-256 (`body`) | **Rejected** at Gate 0 (`PATCH_FORMAT`) |
| **v6** | **`"ZPLUGIN\0"`** | Single-member | 256 B (`vendor` @ 32, `model` @ 64, `package` @ 128) | **32 B** | `char vendor[32]` + `char model[32]` + `uint32_t firmware` | **2 × 4 B IEEE CRC-32** (`original_crc32`, `result_crc32`) | 32 B SHA-256 (`body`) | **Supported (current)** |
| **v7** | **`"ZPLUGIN\0"`** | Bundle envelope | 128 B (`vendor` @ 32, `model` @ 64, `body` @ 96) | 24 B | `char vendor[32]` + `char model[32]` + `uint32_t firmware` | Wraps **v6** members | 32 B SHA-256 (`body`) | **Supported (current)** |

---

## 7. Compatibility Rules and v5 → v6/v7 Hard Cutover Migration

- **Format-version decision:** Switching the 8-byte wire magic from `"SAPATCH\0"` to `"ZPLUGIN\0"` is a breaking wire change affecting both single-member headers and multi-member envelopes. Because `patch_bundle_metadata_check()` distinguishes single-member files from bundles strictly via the `version` field at offset `8`, single-member files bump `5 -> 6` (`PATCH_FORMAT_V6`) and multi-member envelopes bump `4 -> 7` (`PATCH_FORMAT_V7`). Every `(magic, version)` pair in history is now globally unambiguous.
- **Device parser policy: v6/v7-only (`"ZPLUGIN\0"` magic).** No backwards-compatibility shim is carried. Any legacy `"SAPATCH\0"` file (v1–v5, or even `"SAPATCH\0"` paired with v6/v7) and any `"ZPLUGIN\0"` file with an old version fails immediately at Gate 0 with `PATCH_FORMAT` (`detail=2`, `ERR PLUGIN format`) before body hashing or flash I/O. In `list` (`0x12`), old-magic files are classified as `kind=data` rather than `kind=zplugin`.
- **Card file migration:** Previously uploaded `.zpatch` or old-magic `.zplugin` files on the storage card (CFexpress/SD) are unreadable by v6/v7 builds and **must be regenerated and re-uploaded** after upgrading the payload.
- **NAND history archive migration (`SAPHIST2` Schema 4):**
  In `payload/history_mixed.c`, `identity_valid()` accepts only `m->format == PATCH_FORMAT_V6` (with `members == 1`) and `m->format == PATCH_FORMAT_V7`. A private NAND archive recorded by a prior v3/v5 firmware build stores `m->format == 3` or `5` and will fail `root_valid()` under a v6/v7 payload (`PATCH_STATE`).
  **Required upgrade procedure:** Before upgrading the camera payload from a v5 build to a v6/v7 build, run `sapp revert` under the v5 build so `sapp history` reports `HISTORY state=empty` (or re-flash stock firmware), then switch to the v6/v7 payload and upload/install regenerated v6 `.zplugin` files.

---

## 8. Host Tooling Usage (`host/mksappatch.py`)

Build and verify a standalone v6 `.zplugin`:

```sh
python3 host/mksappatch.py \
  --model zr \
  --region nor-eg \
  --orig    eg_stock.bin \
  --patched eg_patched.bin \
  --out     zr-example.zplugin
```

Verify an existing v6 `.zplugin` offline against the stock image (replays all records and verifies magic/version, body SHA-256, per-record CRC-32s, and resulting region SHA-256):

```sh
python3 host/mksappatch.py \
  --model zr \
  --region nor-eg \
  --orig  eg_stock.bin \
  --check zr-example.zplugin
```

Combine independently generated v6 members into a v7 multi-member bundle (members are sorted automatically by `region` ID):

```sh
python3 host/mksappatch.py --bundle combined.zplugin eg.zplugin nisi.zplugin
```

---

## 9. Wire-Visible Protocol Text-Token, Whiteboard, and CLI Inventory (v6/v7 Cutover)

As part of the v6/v7 `"ZPLUGIN\0"` protocol revision, all wire-visible text tokens, view-3 whiteboard kind names, and CLI aliases moved together across device firmware and host client:

### 9.1 Device-Emitted Text Tokens (`payload/patch_job.c`, `payload/client_dispatch.c`, `payload/shell.c`)

| Legacy Token (v1–v5) | Current Token (v6/v7) | Emitted During |
|---|---|---|
| `PATCH metadata=ok vendor="..." ...` | `PLUGIN metadata=ok vendor="..." ...` | Gate 0 metadata pass (`check` / `install`) |
| `PATCH metadata=fail error=<name>` | `PLUGIN metadata=fail error=<name>` | Gate 0 refusal (`check` / `install`) |
| `PATCH scan=<source>` | `PLUGIN scan=<source>` | Scoped check scan source |
| `PATCH declared_region_sha256=<hex>` | `PLUGIN declared_region_sha256=<hex>` | `check` summary |
| `PATCH unit=0x...` / `PATCH lpn=0x...` | `PLUGIN unit=0x...` / `PLUGIN lpn=0x...` | `check` per-unit digest line |
| `PATCH region=<hex> unit=<hex> current_crc32=<hex>` | `PLUGIN region=<hex> unit=<hex> current_crc32=<hex>` | Phase 1 precheck (`install` / `revert`) |
| `PATCH plan=apply` / `PATCH plan=revert` | `PLUGIN plan=apply` / `PLUGIN plan=revert` | Phase 1 plan commit |
| `PATCH verify_unit region=... unit=... status=ok\|fail` | `PLUGIN verify_unit region=... unit=... status=ok\|fail` | Phase 3 post-write readback verify |
| `PATCH torn_unit region=... unit=... ordinal=... scratch=ok` | `PLUGIN torn_unit region=... unit=... ordinal=... scratch=ok` | Crash-recovery Phase 1 torn-unit detection |
| `PATCH scratch_restore region=... unit=... ordinal=... status=ok` | `PLUGIN scratch_restore region=... unit=... ordinal=... status=ok` | Crash-recovery `BEGIN_TX` SCRATCH restore |
| `PATCH omitted_unit_rows=<dec>` | `PLUGIN omitted_unit_rows=<dec>` | Dev text-shell buffer backpressure summary |
| `DONE PATCH STATUS` | `DONE PLUGIN STATUS` | Status query completion |
| `DONE PATCH CHECK` | `DONE PLUGIN CHECK` | `check` success |
| `DONE PATCH REVERT stock` | `DONE PLUGIN REVERT stock` | `revert` success (`state=empty`) |
| `DONE PATCH no changes` | `DONE PLUGIN no changes` | Zero-record `install` no-op |
| `DONE PATCH active` | `DONE PLUGIN active` | `install` success (`phase=ACTIVE`) |
| `ERR PATCH <error_name>` | `ERR PLUGIN <error_name>` | Structured engine error (`FIN.detail = enum patch_error`) |
| `ERR PATCH FTL unavailable mount=...` | `ERR PLUGIN FTL unavailable mount=...` | FTL unavailable on `install` / `revert` |
| `ERR patch_file` | `ERR plugin_file` | Missing card-root `.zplugin` / `.spt` |
| `STATUS operation=patch phase=...` | `STATUS operation=plugin phase=...` | Text status line for active apply job |
| `patch_check=1` | `plugin_check=1` | `INFO` (`0x11`) capability field |

### 9.2 Whiteboard View-3 Kind Names (`host/sapp-client/views.go`)

| Numeric `kind` | Legacy `kind_name` | Current `kind_name` |
|---:|---|---|
| `6` | `patch_apply` | `plugin_apply` |
| `7` | `patch_revert` | `plugin_revert` |
| `8` | `patch_check` | `plugin_check` |

### 9.3 CLI Surface Aliases & Dev Verbs (`host/sapp-client/ops.go`)

| Legacy Alias / Verb | Current Alias / Verb | Target Op |
|---|---|---|
| `patch-list` | `plugin-list` | `list` (`0x12`) |
| `patch-upload` | `plugin-upload` | `upload` (`0x13`) |
| `patch-check` | `plugin-check` | `check` (`0x14`) |
| `patch-apply` | `plugin-apply` | `install` (`0x15`) |
| `patch-history`, `patch-status` | `plugin-history`, `plugin-status` | `history` (`0x18`) |
| `nor-patch-check`, `nor-patch-apply` | `nor-plugin-check`, `nor-plugin-apply` | Dev NOR plugin ops (`0x3c`, `0x3d`) |
| `nand-patch-check`, `nand-patch-apply` | `nand-plugin-check`, `nand-plugin-apply` | Dev NAND plugin ops (`0x55`, `0x56`) |
| `name:patch_name` | `name:plugin_name` | CLI help operand label |
