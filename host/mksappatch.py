#!/usr/bin/env python3
"""Build or verify a v6 .zplugin (or v7 multi-member bundle) with ZPLUGIN magic, CRC32 records, and string vendor/model metadata.

NOR inputs start at the named extent. NAND inputs start at logical NISI page 0.
EG/NISI inputs exclude the two-byte update-package CRC. No device is accessed.
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import zlib


MAGIC = b"ZPLUGIN\0"  # 8-byte wire magic (5a 50 4c 55 47 49 4e 00).
HOST_SUFFIX = ".zplugin"
VERSION = 6
BUNDLE_VERSION = 7
VENDOR_BYTES = 32
MODEL_BYTES = 32
DEFAULT_VENDOR = "Nikon"
HEADER = struct.Struct("<8s4H4I32s32s4Q32s32s32s32s")
RECORD = struct.Struct("<IIQQII")


def crc32_u32(data):
    return zlib.crc32(data) & 0xFFFFFFFF
MODEL_NAMES = {
    "zr": "ZR",
    "z8": "Z8",
    "z6iii": "Z6III",
    "zf": "Zf",
    "z5ii": "Z5II",
    "z50ii": "Z50II",
    "z9": "Z9",
}
VENDOR_NAMES = {
    "zr": "Nikon",
    "z8": "Nikon",
    "z6iii": "Nikon",
    "zf": "Nikon",
    "z5ii": "Nikon",
    "z50ii": "Nikon",
    "z9": "Nikon",
}
REGION_IDS = {"nor-eg": 1, "nand-nisi": 2, "dram-post-load": 3,
              "nor-test-885": 0x80000001}
# Version of the original installed firmware. The minor number is decimal.
FW_VERSIONS = {"zr": (1 << 16) | 10, "z8": (3 << 16) | 11, "z6iii": 2 << 16, "zf": (3 << 16) | 1, "z5ii": (1 << 16) | 10, "z9": (5 << 16) | 30}


def model_key(model):
    return model.lower() if isinstance(model, str) else ""


def canonical_model(model):
    if not isinstance(model, str) or not model:
        raise ValueError("model must be a non-empty string")
    return MODEL_NAMES.get(model.lower(), model)


def default_vendor(model):
    return VENDOR_NAMES.get(model_key(model), DEFAULT_VENDOR)


def encode_id_string(value, size, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as e:
        raise ValueError(f"{label} must be printable ASCII") from e
    if len(raw) >= size:
        raise ValueError(f"{label} exceeds {size - 1} ASCII bytes")
    if any(b < 0x20 or b > 0x7E or b == ord('"') for b in raw):
        raise ValueError(f"{label} contains invalid characters")
    return raw + bytes(size - len(raw))


def decode_id_string(raw, label):
    nul = raw.find(b"\0")
    if nul <= 0 or any(raw[nul:]):
        raise ValueError(f"invalid {label} string in header")
    text = raw[:nul]
    if any(b < 0x20 or b > 0x7E or b == ord('"') for b in text):
        raise ValueError(f"invalid {label} characters in header")
    return text.decode("ascii")


@dataclass(frozen=True)
class Extent:
    base: int        # Chip offset for NOR, logical byte offset for NAND
    length: int
    unit_size: int
    unit_label: str


EXTENTS = {
    ("zr", "nor-eg"): Extent(0x160000, 88_157_349, 0x20000, "NOR units"),
    ("z8", "nor-eg"): Extent(0x160000, 81_807_709, 0x10000, "NOR units"),
    ("z6iii", "nor-eg"): Extent(0x160000, 88_830_365, 0x20000, "NOR units"),
    ("zf", "nor-eg"): Extent(0x160000, 79_144_341, 0x10000, "NOR units"),
    ("z5ii", "nor-eg"): Extent(0x160000, 80_050_549, 0x10000, "NOR units"),
    ("z9", "nor-eg"): Extent(0x160000, 81_823_629, 0x10000, "NOR units"),
    ("zr", "nand-nisi"): Extent(0, 27_377_664, 2048, "logical NAND pages"),
    ("z8", "nand-nisi"): Extent(0, 15_822_848, 2048, "logical NAND pages"),
    ("z6iii", "nand-nisi"): Extent(0, 27_389_952, 2048, "logical NAND pages"),
    ("zf", "nand-nisi"): Extent(0, 27_254_784, 2048, "logical NAND pages"),
    ("z5ii", "nand-nisi"): Extent(0, 27_379_712, 2048, "logical NAND pages"),
    ("z9", "nand-nisi"): Extent(0, 17_940_480, 2048, "logical NAND pages"),
    ("zr", "nor-test-885"): Extent(885 * 0x20000, 0x20000, 0x20000, "NOR units"),
}


def resolve_extent(model, region, size=None):
    extent = EXTENTS.get((model_key(model), region))
    if extent is not None:
        return extent
    if size is None or size <= 0:
        return None
    if region == "nand-nisi":
        return Extent(0, size, 2048, "logical NAND pages")
    return Extent(0x160000 if region == "nor-eg" else 0, size, 0x20000, "NOR units")


def resolve_fw_version(model, fw_version=None):
    if fw_version is not None:
        return parse_fw_version(fw_version)
    key = model_key(model)
    if key not in FW_VERSIONS:
        raise ValueError(f"no default firmware version for model {model!r}; pass --fw-version")
    return FW_VERSIONS[key]


def parse_digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("expected a 64-digit hexadecimal SHA-256")
    return bytes.fromhex(value)


def parse_fw_version(value):
    if isinstance(value, str):
        text = value.strip()
        if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", text):
            raise ValueError("expected a hexadecimal (0x...) or decimal firmware version")
        parsed = int(text, 16 if text.lower().startswith("0x") else 10)
    elif type(value) is int:
        parsed = value
    else:
        raise ValueError("expected a hexadecimal (0x...) or decimal firmware version")
    if not 0 <= parsed <= 0xFFFFFFFF:
        raise ValueError("firmware version out of uint32 range")
    return parsed


def read_region(path, extent=None):
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size == 0:
            raise ValueError(f"{path}: region input is empty")
        if extent is not None and size > extent.length:
            raise ValueError(f"{path}: size {size} exceeds catalog extent {extent.length}")
        data = f.read(size + 1)
    if len(data) != size:
        raise ValueError(f"{path}: region length changed while reading")
    return data


def changed_runs(old, new):
    """Yield maximal runs of unequal bytes. A run may span a chunk or an erase unit."""
    if len(old) != len(new):
        raise ValueError("original and patched regions differ in length")
    first = None
    for pos in range(0, len(old), 65536):
        left = old[pos:pos + 65536]
        right = new[pos:pos + 65536]
        if left == right:
            if first is not None:
                yield first, pos
                first = None
            continue
        for i, (a, b) in enumerate(zip(left, right), pos):
            if a != b:
                if first is None:
                    first = i
            elif first is not None:
                yield first, i
                first = None
    if first is not None:
        yield first, len(old)


def check_nfp_preimages(path, original):
    """Check all catalog rows, including alternatives omitted by a selected profile."""
    with path.open(encoding="utf-8") as f:
        catalog = json.load(f)
    if (not isinstance(catalog, dict) or catalog.get("schema") != 2
            or not isinstance(catalog.get("patches"), list) or not catalog["patches"]):
        raise ValueError("expected a schema-2 NFP combination recipe catalog")
    source = memoryview(original)
    for i, row in enumerate(catalog["patches"]):
        try:
            pos = int(row["offset"], 16)
            size = row["bytes"]
            digest = parse_digest(row["old_sha256"])
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"NFP preimage {i}: invalid recipe record") from e
        if type(size) is not int or size <= 0 or pos < 0 or pos + size > len(source):
            raise ValueError(f"NFP preimage {i}: range outside installed region")
        if hashlib.sha256(source[pos:pos + size]).digest() != digest:
            raise ValueError(f"NFP preimage {i} at {pos:#x}: SHA-256 mismatch")
    return len(catalog["patches"])


def write_patch(f, model, region, vendor_pkg, old, new, *, spans=None, fw_version=None, vendor=None):
    if len(old) != len(new):
        raise ValueError("original and patched regions differ in length")
    if not old:
        raise ValueError("region input is empty")
    model_str = canonical_model(model)
    vendor_str = default_vendor(model) if vendor is None else vendor
    vendor_raw = encode_id_string(vendor_str, VENDOR_BYTES, "vendor")
    model_raw = encode_id_string(model_str, MODEL_BYTES, "model")
    fw_target = resolve_fw_version(model, fw_version)
    pkg_hash = bytes(32) if vendor_pkg is None else vendor_pkg
    if not isinstance(pkg_hash, (bytes, bytearray)) or len(pkg_hash) != 32:
        raise ValueError("vendor package digest must be 32 bytes")
    before, after = memoryview(old), memoryview(new)
    # Windows constrain where edits are allowed. Only actual differences enter
    # the file, including when two authorized windows meet in one changed run.
    if spans is not None:
        previous_end = 0
        for start, end in spans:
            if not previous_end <= start < end <= len(old):
                raise ValueError("declared windows must be sorted, nonoverlapping and inside the region")
            if before[previous_end:start] != after[previous_end:start]:
                raise ValueError("changed bytes outside the declared windows")
            previous_end = end
        if before[previous_end:] != after[previous_end:]:
            raise ValueError("changed bytes outside the declared windows")

    count = sum(1 for _ in changed_runs(old, new))
    data_offset = HEADER.size + count * RECORD.size
    cursor = data_offset
    body_hash = hashlib.sha256()
    f.seek(HEADER.size)
    for start, end in changed_runs(old, new):
        record = RECORD.pack(REGION_IDS[region], end - start, start, cursor,
                             crc32_u32(before[start:end]),
                             crc32_u32(after[start:end]))
        f.write(record)
        body_hash.update(record)
        cursor += end - start
    for start, end in changed_runs(old, new):
        literal = after[start:end]
        f.write(literal)
        body_hash.update(literal)
    f.seek(0)
    f.write(HEADER.pack(MAGIC, VERSION, HEADER.size, RECORD.size, 0,
                        count, REGION_IDS[region], fw_target, 0,
                        vendor_raw, model_raw,
                        len(old), HEADER.size, data_offset, cursor, bytes(pkg_hash),
                        hashlib.sha256(before).digest(), hashlib.sha256(after).digest(),
                        body_hash.digest()))


@dataclass
class Summary:
    records: int
    literal_bytes: int
    units: set
    expected_hash: bytes
    file_size: int
    vendor: str = DEFAULT_VENDOR
    model: str = ""
    firmware: int = 0
    package_hash: bytes = b""


def verify_patch(path, model, region, vendor_pkg, original, patched=None, *, fw_version=None, vendor=None):
    """Read the stored v6 file, validate its metadata gate, geometry, body SHA-256 and record CRC32s, and replay into SHA-256."""
    del vendor_pkg  # Package digest is informational provenance, never a refusal gate.
    extent = resolve_extent(model, region, len(original))
    expected_model = canonical_model(model)
    expected_vendor = default_vendor(model) if vendor is None else vendor
    fw_target = resolve_fw_version(model, fw_version)
    with path.open("rb") as table, path.open("rb") as literals:
        stat = os.fstat(table.fileno())
        if not os.path.samestat(stat, os.fstat(literals.fileno())):
            raise ValueError("patch file changed while opening")
        header = table.read(HEADER.size)
        if len(header) != HEADER.size:
            raise ValueError("truncated patch header")
        (magic, version, header_size, record_size, reserved, count, region_id, fw, flags,
         vendor_raw, model_raw, length, record_off, data_off, file_len, package_hash,
         old_hash, expected_hash, body_hash) = HEADER.unpack(header)
        if (magic, version, header_size, record_size, reserved, flags) != (
                MAGIC, VERSION, HEADER.size, RECORD.size, 0, 0):
            raise ValueError("invalid v6 header or record format")
        hdr_vendor = decode_id_string(vendor_raw, "vendor")
        hdr_model = decode_id_string(model_raw, "model")
        if hdr_vendor != expected_vendor:
            raise ValueError(f"vendor mismatch: header={hdr_vendor!r} expected={expected_vendor!r}")
        if hdr_model != expected_model:
            raise ValueError(f"model mismatch: header={hdr_model!r} expected={expected_model!r}")
        if fw != fw_target:
            raise ValueError(f"firmware version mismatch: header={fw:#010x} expected={fw_target:#010x}")
        if region_id != REGION_IDS[region]:
            raise ValueError("organizational region id mismatch")
        if length == 0 or length != len(original) or (extent is not None and length > extent.length):
            raise ValueError("installed region length mismatch")
        if (record_off != HEADER.size or data_off != record_off + count * RECORD.size
                or file_len != stat.st_size or data_off > file_len):
            raise ValueError("invalid record table, data offset or file length")
        if not count <= file_len - data_off <= length:
            raise ValueError("literal byte count incompatible with record count or region length")
        if hashlib.sha256(original).digest() != old_hash:
            raise ValueError("original installed region SHA-256 mismatch")
        if patched is not None and (len(patched) != length or hashlib.sha256(patched).digest() != expected_hash):
            raise ValueError("expected installed region differs from supplied candidate")
        stored_body = hashlib.sha256()
        for chunk in iter(lambda: table.read(1 << 20), b""):
            stored_body.update(chunk)
        if stored_body.digest() != body_hash:
            raise ValueError("record table and replacement data SHA-256 mismatch")

        table.seek(record_off)
        literals.seek(data_off)
        source = memoryview(original)
        replay = hashlib.sha256()
        previous_end, cursor = 0, data_off
        units = set()
        for i in range(count):
            raw = table.read(RECORD.size)
            if len(raw) != RECORD.size:
                raise ValueError(f"record {i}: truncated table")
            target, size, start, data_at, preimage, replacement = RECORD.unpack(raw)
            end = start + size
            if target != region_id or size == 0 or start < previous_end or end > length:
                raise ValueError(f"record {i}: invalid target, empty, unordered, overlapping or outside region")
            if i and start == previous_end:
                raise ValueError(f"record {i} at {start:#x}: adjacent records split a maximal changed-byte run")
            if data_at != cursor or cursor + size > file_len:
                raise ValueError(f"record {i}: invalid literal file offset or length")
            source_range = source[start:end]
            if crc32_u32(source_range) != preimage:
                raise ValueError(f"record {i} at {start:#x}: original-range CRC32 mismatch")
            literal = literals.read(size)
            if len(literal) != size or crc32_u32(literal) != replacement:
                raise ValueError(f"record {i} at {start:#x}: replacement CRC32 mismatch")
            for at, (old_byte, new_byte) in enumerate(zip(source_range, literal), start):
                if old_byte == new_byte:
                    raise ValueError(f"record {i}: unchanged literal byte at region offset {at:#x}")
            replay.update(source[previous_end:start])
            replay.update(literal)
            units.update(range((extent.base + start) // extent.unit_size,
                               (extent.base + end - 1) // extent.unit_size + 1))
            previous_end, cursor = end, cursor + size
        if cursor != file_len:
            raise ValueError("unreferenced trailing replacement data")
        replay.update(source[previous_end:])
        if replay.digest() != expected_hash:
            raise ValueError("replayed installed region SHA-256 mismatch")
        return Summary(count, cursor - data_off, units, expected_hash, file_len,
                       hdr_vendor, hdr_model, fw, package_hash)


def build_verified(out, model, region, vendor_pkg, original, patched, *,
                   spans=None, fw_version=None, vendor=None):
    out.parent.mkdir(parents=True, exist_ok=True)
    temp = tempfile.NamedTemporaryFile(dir=out.parent, prefix=f".{out.name}.", delete=False)
    temp_path = Path(temp.name)
    try:
        with temp:
            write_patch(temp, model, region, vendor_pkg, original, patched,
                        spans=spans, fw_version=fw_version, vendor=vendor)
        summary = verify_patch(temp_path, model, region, vendor_pkg, original, patched,
                               fw_version=fw_version, vendor=vendor)
        os.replace(temp_path, out)
        return summary
    finally:
        temp_path.unlink(missing_ok=True)


def output_path(path):
    """Append the host suffix to a bare output name. Respect explicit filenames."""
    return path if path.suffix else path.with_suffix(HOST_SUFFIX)


ENVELOPE = struct.Struct("<8s4HIIQ32s32s32s")
DIRECTORY = struct.Struct("<IIQQ")


def build_bundle(paths, output):
    """Combine independently generated v6 files into a v7 envelope without changing their relative offsets."""
    members = {}
    target = None
    for path in paths:
        if output.exists() and output.samefile(path):
            raise ValueError("output aliases a member")
        data = path.read_bytes()
        if len(data) < HEADER.size:
            raise ValueError("truncated member")
        (magic, version, hs, rs, reserved, count, region, firmware, flags,
         vendor_raw, model_raw, extent, table, literals, size, _package, _, _, body) = HEADER.unpack_from(data)
        if ((magic, version, hs, rs, reserved) != (MAGIC, VERSION, HEADER.size, RECORD.size, 0) or flags or
                table != hs or literals != hs + rs * count or literals > size or size != len(data) or
                size - literals > extent or hashlib.sha256(data[hs:]).digest() != body):
            raise ValueError("invalid member")
        vendor_str = decode_id_string(vendor_raw, "vendor")
        model_str = decode_id_string(model_raw, "model")
        if target is not None and target != (vendor_str, model_str, firmware):
            raise ValueError("members target different vendor, model or firmware")
        target = vendor_str, model_str, firmware
        if region in members or region not in (1, 2, 0x80000001):
            raise ValueError("duplicate or unsupported region")
        cursor, end = literals, 0
        for i in range(count):
            tag, length, off, pos, _, res_crc = RECORD.unpack_from(data, hs + rs * i)
            if (tag != region or not length or off < end or off + length > extent or
                    pos != cursor or pos + length > size or
                    crc32_u32(data[pos:pos + length]) != res_crc):
                raise ValueError("invalid member record")
            cursor, end = pos + length, off + length
        if cursor != size:
            raise ValueError("unclaimed member bytes")
        members[region] = data
    if not target:
        raise ValueError("at least one member required")
    vendor_str, model_str, firmware = target
    vendor_raw = encode_id_string(vendor_str, VENDOR_BYTES, "vendor")
    model_raw = encode_id_string(model_str, MODEL_BYTES, "model")
    directory = bytearray()
    at = ENVELOPE.size + DIRECTORY.size * len(members)
    ordered = sorted(members)
    for tag in ordered:
        directory.extend(DIRECTORY.pack(tag, 0, at, len(members[tag])))
        at += len(members[tag])
    h = hashlib.sha256(directory)
    for tag in ordered:
        h.update(members[tag])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(ENVELOPE.pack(MAGIC, BUNDLE_VERSION, ENVELOPE.size, DIRECTORY.size, 0,
                                    firmware, len(members), at, vendor_raw, model_raw, h.digest()))
            tmp.write(directory)
            for tag in ordered:
                tmp.write(members[tag])
            tmp.close()
            os.replace(name, output)
        finally:
            name.unlink(missing_ok=True)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--bundle"]:
        parser = argparse.ArgumentParser(description="Emit a v7 envelope of v6 members")
        parser.add_argument("output", type=Path)
        parser.add_argument("members", nargs="+", type=Path)
        args = parser.parse_args(argv[1:])
        try:
            build_bundle(args.members, args.output)
        except (OSError, ValueError) as e:
            parser.exit(1, f"{parser.prog}: {e}\n")
        return
    parser = argparse.ArgumentParser(description=__doc__, epilog="To combine v6 files: mksappatch.py --bundle OUTPUT MEMBER [MEMBER ...]")
    parser.add_argument("--vendor", default=None, help="camera vendor string (default: Nikon)")
    parser.add_argument("--model", required=True, help="camera model string (e.g. ZR, Z8, Z6III, Zf, Z5II, Z50II)")
    parser.add_argument("--region", required=True, choices=("nor-eg", "nand-nisi", "nor-test-885"))
    parser.add_argument("--fw-version", help="override firmware version u32 (hex 0x... or decimal; default: model pin)")
    parser.add_argument("--vendor-pkg", default=None, metavar="HASH",
                        help="optional provenance SHA-256 of the original encoded vendor update (informational)")
    parser.add_argument("--orig", required=True, type=Path, help="original installed region")
    parser.add_argument("--patched", type=Path, help="patched installed region (required for --out)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--out", type=Path, help="output file (default: patched input with .zplugin suffix)")
    mode.add_argument("--check", type=Path, help="verify and simulate an existing patch")
    parser.add_argument("--nfp-preimages", type=Path, metavar="COMBINATIONS.JSON",
                        help="also verify every NFP catalog preimage against the Z8 original EG")
    args = parser.parse_args(argv)
    if args.check is None:
        if args.patched is None:
            parser.error("building requires --patched")
        args.out = output_path(args.out) if args.out else args.patched.with_suffix(HOST_SUFFIX)
    if args.nfp_preimages and (model_key(args.model), args.region) != ("z8", "nor-eg"):
        parser.error("--nfp-preimages requires --model z8 --region nor-eg")
    try:
        fw_version = resolve_fw_version(args.model, args.fw_version)
        vendor_str = default_vendor(args.model) if args.vendor is None else args.vendor
        pkg_hash = parse_digest(args.vendor_pkg) if args.vendor_pkg is not None else bytes(32)
        known_extent = EXTENTS.get((model_key(args.model), args.region))
        original = read_region(args.orig, known_extent)
        extent = resolve_extent(args.model, args.region, len(original))
        patched = read_region(args.patched, known_extent) if args.patched is not None else None
        if args.nfp_preimages:
            n = check_nfp_preimages(args.nfp_preimages, original)
            print(f"NFP catalog preimages verified: {n}/{n}")
        if args.out is not None:
            if args.out.exists() and any(args.out.samefile(p) for p in
                                         (args.orig, args.patched, args.nfp_preimages) if p is not None):
                raise ValueError("output aliases an input file")
            summary = build_verified(args.out, args.model, args.region, pkg_hash, original, patched,
                                     fw_version=fw_version, vendor=vendor_str)
        else:
            summary = verify_patch(args.check, args.model, args.region, pkg_hash, original, patched,
                                   fw_version=fw_version, vendor=vendor_str)
    except (OSError, ValueError) as e:
        parser.exit(1, f"{parser.prog}: {e}\n")
    path = args.out or args.check
    print(f'Verified {path} (vendor="{summary.vendor}" model="{summary.model}" '
          f'fw={summary.firmware:#010x} region={args.region})')
    print(f"records={summary.records} literal_bytes={summary.literal_bytes} file_bytes={summary.file_size}")
    print("source_equal_literal_bytes=0 adjacent_record_pairs=0")
    if path.name.lower().endswith("-rev" + HOST_SUFFIX):
        print("BUILD-ONLY inverse contains the original restoration bytes.")
    ids = ", ".join(map(str, sorted(summary.units))) or "none"
    print(f"{extent.unit_label} affected={len(summary.units)}: {ids}")
    print(f"expected_region_sha256={summary.expected_hash.hex()}")


if __name__ == "__main__":
    sys.exit(main())
