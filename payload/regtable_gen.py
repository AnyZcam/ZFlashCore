#!/usr/bin/env python3
"""Regenerate or verify the table body of regtable.c from source/table.tsv.

    python3 regtable_gen.py            print the table body to stdout
    python3 regtable_gen.py --check    exit 0 only if regtable.c carries that
                                       body byte for byte
    python3 regtable_gen.py --write    replace the body in regtable.c in place

--tsv PATH and --c PATH override the defaults (../source/table.tsv and
regtable.c, both relative to this script). The body is everything between the
BEGIN GENERATED and END GENERATED lines. Rows are emitted in file order and
never sorted; address and value text is copied verbatim from the TSV.
"""
import argparse
import itertools
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
COLUMNS = ("sequence", "phase", "address", "width", "value")
HEX = re.compile(r"0x[0-9a-fA-F]+\Z")
BODY = re.compile(r"(/\* BEGIN GENERATED[^\n]*\n)(.*?)(/\* END GENERATED \*/\n)", re.S)


def die(msg):
    sys.exit(f"regtable_gen.py: {msg}")


def read_rows(tsv):
    lines = tsv.read_text().splitlines()
    header = lines[0].split("\t")
    missing = [c for c in COLUMNS if c not in header]
    if missing:
        die(f"{tsv}: missing column(s) {missing}")
    rows = []
    for n, line in enumerate(lines[1:], 1):
        cells = line.split("\t")
        seq, phase, addr, width, value = (cells[header.index(c)] for c in COLUMNS)
        where = f"{tsv}: row {n}"
        if seq != str(n):
            die(f"{where}: sequence is {seq}; file order must be the issue order")
        if width not in ("4", "8"):
            die(f"{where}: width {width} is not 4 or 8")
        if not HEX.match(addr) or not HEX.match(value):
            die(f"{where}: address and value must be 0x-prefixed hex")
        if int(addr, 16) >= 1 << 32 or int(addr, 16) % int(width):
            die(f"{where}: {addr} is not a {width}-aligned 32-bit address")
        if int(value, 16) >= 1 << 32:
            die(f"{where}: {value} needs more than 32 bits; widen struct reg")
        rows.append((n, phase, addr, width, value))
    return rows


def body(rows):
    out = []
    for phase, group in itertools.groupby(rows, key=lambda r: r[1]):
        group = list(group)
        out.append(f"/* {group[0][0]}..{group[-1][0]} {phase} */")
        out += [f"W{width}({addr}, {value})," for _, _, addr, width, value in group]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    ap.add_argument("--tsv", type=pathlib.Path, default=HERE.parent / "source/table.tsv")
    ap.add_argument("--c", type=pathlib.Path, default=HERE / "regtable.c")
    args = ap.parse_args()

    rows = read_rows(args.tsv)
    text = body(rows)
    wide = sum(r[3] == "8" for r in rows)
    summary = f"{len(rows)} rows ({wide} x 64-bit, {len(rows) - wide} x 32-bit)"
    if not (args.check or args.write):
        sys.stdout.write(text)
        return
    src = args.c.read_text()
    found = BODY.search(src)
    if not found:
        die(f"{args.c}: BEGIN/END GENERATED markers not found")
    if args.write:
        args.c.write_text(src[:found.start(2)] + text + src[found.end(2):])
        print(f"gen: wrote {summary} into {args.c.name}")
    elif found.group(2) == text:
        print(f"gen: {args.c.name} table body matches {args.tsv.name}, {summary}")
    else:
        die(f"{args.c}: table body differs from {args.tsv}")


if __name__ == "__main__":
    main()
