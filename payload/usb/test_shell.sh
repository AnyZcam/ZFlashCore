#!/bin/sh
# Synthetic native tests only. No camera, USB device, card, or target execution.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-shell/tests build-usb
extra=-DPAYLOAD_TEXT_SHELL=1
model=-DPAYLOAD_MODEL_Z6III
binary=build-shell/tests/shell
log=build-shell/offline-test.log
if [ "${1:-}" = --sap1-dev-tests ]; then
    model='-DPAYLOAD_MODEL_ZR -DPAYLOAD_MILESTONE_N -DPAYLOAD_NAND_HISTORY_QUALIFIED=1'
    extra='-DPAYLOAD_SAP1=1 -DPAYLOAD_TEXT_SHELL=0 client_framed.c client_framed_dispatch.c client_dev.c nand_history.c history_mixed.c client_flash_file.c client_flash_seq.c -Wl,--wrap=nor_stream_crc_read'
    binary=build-shell/tests/sap1-dev
    log=build-shell/sap1-dev.log
    ${HOST_CC:-cc} -std=gnu11 -O2 -Wall -Wextra -Werror -DUSB_HOST_TEST -DUSB_SHELL -DPAYLOAD_TEXT_SHELL=1 \
        -DPAYLOAD_MILESTONE_N -DPAYLOAD_MODEL_ZR -I. -Ifatfs -include shell_ffconf.h \
        tests/sap1_ftl_media.c client_whiteboard.c -o build-shell/tests/sap1-ftl-media
    build-shell/tests/sap1-ftl-media > build-shell/tests/sap1-ftl-pages.bin
    PYTHONPATH=tests python3 -c 'import hashlib, struct, sys; from test_sappatch import EG, H, R, UNIT, CRC, id_bytes; from test_client_surface import VENDOR; stock_sha = bytes.fromhex("606d6116dc8e1560fb1608743a18840e0f7ab2617d11bcf02af025405aca1542"); body = R.pack(EG, 1, 12, H.size + R.size, CRC(b"\xff"), CRC(b"!")) + b"!"; hdr = H.pack(b"ZPLUGIN\0", 6, H.size, R.size, 0, 1, EG, 0x1000a, 0, id_bytes("Nikon"), id_bytes("ZR"), 0x5412ca5, H.size, H.size + R.size, H.size + len(body), VENDOR, stock_sha, bytes(32), hashlib.sha256(body).digest()); sys.stdout.buffer.write(hdr + body)' > build-shell/tests/sap1-scratch.spt
fi
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DPAYLOAD_DEV_EXTRACT=1 -DUSB_HOST_TEST -DUSB_SHELL $model -DNVME_HOST_TEST -DNVME_POLL_CAP=256 \
    -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -include shell_ffconf.h -I. -Ifatfs \
    $extra usb/test_shell.c usb/board.c usb/dwc3.c usb/ep0.c usb/bulk.c usb/cdc.c shell.c client_whiteboard.c client_protocol.c client_dispatch.c client_card.c client_update.c patch_bundle.c probe.c crc32.c tests/probe_model.c \
    nor.c sappatch.c patch_job.c patch_regions.c sha256.c tests/nor_model.c nvme_c.c diskio.c fatfs/ff.c fatfs/ffunicode.c tests/shell_storage.c perf.c nf_init.c nand.c nand_job.c nand_scan.c scout.c scout_report.c nand_write.c nand_write_hw.c nand_ftl.c tests/nand_model.c \
    -Wl,--wrap=probe_load32,--wrap=probe_store32,--wrap=f_write,--wrap=f_read,--wrap=f_close,--wrap=f_sync,--wrap=crc32_update -o "$binary"
"$binary" "$@" >"$log" 2>&1 || { cat "$log"; exit 1; }
cat "$log"
