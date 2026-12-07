#!/usr/bin/env python3
"""Wrap the minimal ELF body in a stock SAPP header; no device access."""
from pathlib import Path
import argparse
import hashlib
import struct
from verify_build import ELF


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('elf', type=Path)
    p.add_argument('body', type=Path)
    p.add_argument('image', type=Path)
    a = p.parse_args()
    e = ELF(a.elf)
    load = e.addr('__sapp_destination')
    header = e.addr('__sapp_header_offset')
    body = e.addr('__sapp_body_offset')
    assert header == 0x1500 and body == header + 256
    assert e.entry == load + body and body % 4 == 0
    image = bytearray(body) + a.body.read_bytes()
    assert len(image) <= e.addr('__sapp_image_limit')
    assert len(image) == e.addr('__image_end') - load
    struct.pack_into('<I', image, 0, 0x14000000 | (body // 4))
    struct.pack_into('<Q', image, header, load)
    image[header + 0x10:header + 0x14] = b'SAPP'
    image[header + 0x24] = 4
    disc = e.addr('__sapp_discriminator')
    image[header + 0x25] = disc
    if disc == 1:
        # Z9 BootFW 0x400e0548 computes load_addr + (file_size << 3) before memset
        # when (file_size & 0xfff) != 0; pad every Z9 SAPP image to 4096 bytes.
        rem = len(image) % 4096
        if rem:
            image.extend(bytes(4096 - rem))
        assert len(image) % 4096 == 0 and len(image) <= e.addr('__sapp_image_limit')
    a.image.write_bytes(image)
    digest = hashlib.sha256(image).hexdigest()
    a.image.with_suffix(a.image.suffix + '.sha256').write_text(f'{digest}  {a.image.name}\n')
    print(f'{a.image}: {len(image)} bytes sha256={digest}')


if __name__ == '__main__':
    main()
