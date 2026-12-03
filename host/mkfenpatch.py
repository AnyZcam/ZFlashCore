#!/usr/bin/env python3
"""Verify ZR C1.10 hook windows and package only their changed bytes into a .zplugin."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

import mksappatch as wire


MODEL, REGION = "zr", "nor-eg"
EXTENT = wire.EXTENTS[MODEL, REGION]
VENDOR = bytes.fromhex("43bf4f5f1278fa6b0a551ceb6fa4ee749dc74bbc8a5ef4fba19b30062184e546")
STOCK = bytes.fromhex("606d6116dc8e1560fb1608743a18840e0f7ab2617d11bcf02af025405aca1542")
DEFAULT_OUT = Path(__file__).resolve().parent / "patches" / "zr-fenestra-c110.zplugin"


def read_stock(path):
    """Read a P0 NOR snapshot, an installed EG, or its CRC-bearing vendor member."""
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size == 0x8000000:
            f.seek(EXTENT.base)
        elif size not in (EXTENT.length, EXTENT.length + 2):
            raise ValueError(f"{path}: expected the ZR 128 MiB P0, installed EG or stock EG member")
        original = f.read(EXTENT.length)
        if size == EXTENT.length + 2:
            from binascii import crc_hqx
            if crc_hqx(f.read(2), crc_hqx(original, 0)) != 0:
                raise ValueError("vendor member CRC16 mismatch")
    if len(original) != EXTENT.length or hashlib.sha256(original).digest() != STOCK:
        raise ValueError("original does not match the pinned ZR C1.10 installed EG SHA-256")
    return original


@dataclass(frozen=True)
class Hook:
    name: str
    group: str
    offset: int
    literal: bytes


def field(row, *names):
    keys = [key for key in names if key in row]
    if not keys:
        return None
    if any(row[key] != row[keys[0]] for key in keys[1:]):
        raise ValueError(f"conflicting values for {', '.join(keys)}")
    return row[keys[0]]


def byte_string(value):
    if isinstance(value, str):
        return bytes.fromhex(value.strip().removeprefix("0x"))
    if isinstance(value, list) and all(type(n) is int and 0 <= n <= 255 for n in value):
        return bytes(value)
    raise ValueError("expected hex bytes or an array of octets")


def select_hooks(document, stock):
    """Audit every supplied C1.10 stock window, including incomplete hooks."""
    if isinstance(document, dict) and "c110_eg_sha256" in document:
        if wire.parse_digest(document["c110_eg_sha256"]) != STOCK:
            raise ValueError("hook table identifies a different C1.10 EG SHA-256")
    rows = field(document, "hooks", "entries") if isinstance(document, dict) else document
    if not isinstance(rows, list):
        raise ValueError("expected a hook array, or an object containing hooks or entries")
    selected, skipped, matched = [], [], 0
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"row {index}: expected an object")
        name = row.get("name")
        group = field(row, "feature_group", "group") or row.get("feature")
        status = field(row, "resolution_status", "status")
        if not all(isinstance(s, str) and s.strip() for s in (name, group, status)):
            raise ValueError(f"row {index}: name, feature group and resolution status are required")
        label = f"row {index} [{group}] {name}"
        if row.get("c110_target_outside_eg") is True:
            skipped.append(f"{label}: C1.10 target outside EG")
            continue
        raw_at = field(row, "c110_eg_offset", "c110_eg_file_offset", "eg_file_offset", "eg_offset", "offset")
        old = field(row, "c110_original_bytes", "original_bytes", "original_hex", "original")
        new = field(row, "replacement_bytes", "replacement_hex", "replacement")
        if raw_at is None or old is None:
            skipped.append(f"{label}: status={status}, C1.10 stock offset or original unavailable")
            continue
        try:
            if type(raw_at) is int:
                at = raw_at
            elif isinstance(raw_at, str):
                raw_at = raw_at.strip()
                at = int(raw_at, 16 if raw_at.lower().startswith("0x") else 10)
            else:
                raise ValueError("offset must be an integer or an integer string")
            before = byte_string(old)
        except ValueError as e:
            raise ValueError(f"{label}: {e}") from e
        if not before or ("width_bytes" in row and row["width_bytes"] != len(before)):
            raise ValueError(f"{label}: empty original or declared width differs from original")
        if at < 0 or at + len(before) > len(stock):
            raise ValueError(f"{label}: EG offset {at:#x} and length {len(before)} outside region")
        actual = stock[at:at + len(before)]
        if before != actual:
            delta = next(i for i, (a, b) in enumerate(zip(before, actual)) if a != b)
            skipped.append(f"{label}: preimage mismatch at EG+{at + delta:#x}, "
                           f"table={before[delta]:02x} stock={actual[delta]:02x}")
            continue
        matched += 1
        if status.strip().lower() not in ("resolved", "verified") or row.get("target_status") == "unresolved":
            skipped.append(f"{label}: status={status}, target={row.get('target_status', 'unspecified')}, "
                           f"stock verified at EG+{at:#x}")
            continue
        if new is None:
            skipped.append(f"{label}: replacement unavailable, stock verified at EG+{at:#x}")
            continue
        try:
            after = byte_string(new)
        except ValueError as e:
            raise ValueError(f"{label}: {e}") from e
        if len(after) != len(before):
            raise ValueError(f"{label}: expected equal original and replacement lengths")
        full_write = row.get("requires_full_window_write", False)
        if not isinstance(full_write, bool):
            raise ValueError(f"{label}: requires_full_window_write must be a boolean")
        if full_write and any(old_byte == new_byte for old_byte, new_byte in zip(before, after)):
            raise ValueError(f"{label}: full-window write at EG+{at:#x} would require unchanged bytes")
        if before == after:
            skipped.append(f"{label}: replacement equals stock at EG+{at:#x}")
        else:
            selected.append(Hook(name, group, at, after))
    selected.sort(key=lambda hook: hook.offset)
    for left, right in zip(selected, selected[1:]):
        if left.offset + len(left.literal) > right.offset:
            raise ValueError(f"overlapping resolved hooks: {left.name} and {right.name} at EG+{right.offset:#x}")
    return selected, skipped, matched


def reverse_path(forward):
    return forward.with_name(forward.stem + "-rev" + forward.suffix)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@contextmanager
def publication_lock(forward):
    """Serialize the two final renames. The OS releases the lock on process exit."""
    if os.name == "nt":
        path = forward.with_name(f".{forward.name}.publishing")
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_TEMPORARY)
        except FileExistsError:
            raise ValueError(f"publication already in progress for {forward}") from None
    else:
        import fcntl
        fd = os.open(forward.parent, os.O_RDONLY)
    try:
        if os.name != "nt":
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def publish(stage, forward, reverse):
    """Withdraw the old forward first, and expose the new one after its companion."""
    old_forward, old_reverse = stage / "previous-forward", stage / "previous-reverse"
    if forward.is_dir() or reverse.is_dir():
        raise ValueError("an output path names a directory")
    if forward.exists() or forward.is_symlink():
        forward.replace(old_forward)
    installed = False
    try:
        if reverse.exists() or reverse.is_symlink():
            reverse.replace(old_reverse)
        (stage / "inverse").replace(reverse)
        installed = True
        (stage / "forward").replace(forward)
    except OSError:
        if old_reverse.exists() or old_reverse.is_symlink():
            old_reverse.replace(reverse)
        elif installed:
            reverse.unlink()
        if old_forward.exists() or old_forward.is_symlink():
            old_forward.replace(forward)
        raise


def generate(hooks_path, original_path, out):
    stock = read_stock(original_path)
    document = json.loads(hooks_path.read_text(encoding="utf-8"))
    hooks, skipped, matched = select_hooks(document, stock)
    for message in skipped:
        print(f"SKIP {message}")
    print(f"hooks={len(hooks) + len(skipped)} stock_preimages_verified={matched} "
          f"selected={len(hooks)} skipped={len(skipped)}")
    if not hooks:
        raise ValueError(f"no matching changed, resolved hooks ({len(skipped)} skipped)")
    result, spans = bytearray(stock), []
    for hook in hooks:
        end = hook.offset + len(hook.literal)
        result[hook.offset:end] = hook.literal
        spans.append((hook.offset, end))
    forward = wire.output_path(out)
    reverse = reverse_path(forward)
    for path in (forward, reverse):
        if path.exists() and any(path.samefile(p) for p in (hooks_path, original_path)):
            raise ValueError(f"{path}: output aliases an input")
    forward.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=forward.parent, prefix=".fenpatch-") as tmp:
        stage = Path(tmp)
        summary = wire.build_verified(stage / "forward", MODEL, REGION, VENDOR, stock, result, spans=spans)
        wire.build_verified(stage / "inverse", MODEL, REGION, VENDOR, result, stock, spans=spans)
        hashes = {name: file_hash(stage / name) for name in ("forward", "inverse")}
        with publication_lock(forward):
            publish(stage, forward, reverse)
    ids = ", ".join(map(str, sorted(summary.units)))
    print(f"records={summary.records} skipped={len(skipped)} literal_bytes={summary.literal_bytes} "
          f"file_bytes={summary.file_size} NOR_units={len(summary.units)} [{ids}]")
    window_bytes = sum(end - start for start, end in spans)
    print(f"omitted_unchanged_window_bytes={window_bytes - summary.literal_bytes} "
          "source_equal_literal_bytes=0 adjacent_record_pairs=0")
    print(f"original_region_sha256={STOCK.hex()}\nexpected_region_sha256={summary.expected_hash.hex()}")
    print(f"forward_sha256={hashes['forward']} {forward}")
    print(f"reverse_sha256={hashes['inverse']} {reverse} (offline build fixture only)")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hooks", required=True, type=Path, help="JSON hook table with EG-relative offsets")
    parser.add_argument("--orig", required=True, type=Path, help="ZR C1.10 P0 NOR, installed EG or stock EG member")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="forward file (default: %(default)s)")
    args = parser.parse_args(argv)
    try:
        generate(args.hooks, args.orig, args.out)
    except (OSError, ValueError) as e:
        parser.exit(1, f"{parser.prog}: {e}\n")


if __name__ == "__main__":
    sys.exit(main())
