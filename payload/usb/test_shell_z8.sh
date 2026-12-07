#!/bin/sh
# Z8-profile NOR fixture tests (64 KiB erase-unit geometry).
# Synthetic native tests only. No camera, USB device, card, or target execution.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-shell/tests build-usb
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DPAYLOAD_DEV_EXTRACT=1 -DUSB_HOST_TEST -DUSB_SHELL -DNVME_HOST_TEST -DNVME_POLL_CAP=256 \
    -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_Z8 -DPAYLOAD_TEXT_SHELL=1 -DPATCH_SCHEDULER_FIXTURE \
    -include shell_ffconf.h -I. -Ifatfs \
    usb/test_shell.c usb/board.c usb/dwc3.c usb/ep0.c usb/bulk.c usb/cdc.c shell.c client_whiteboard.c client_protocol.c client_dispatch.c client_card.c client_update.c patch_bundle.c probe.c crc32.c tests/probe_model.c \
    nor.c sappatch.c patch_job.c patch_regions.c sha256.c tests/nor_model.c nvme_c.c diskio.c fatfs/ff.c fatfs/ffunicode.c tests/shell_storage.c perf.c nf_init.c nand.c nand_job.c nand_scan.c scout.c scout_report.c nand_write.c nand_write_hw.c nand_ftl.c tests/nand_model.c \
    -Wl,--wrap=patch_job_confirmed,--wrap=patch_job_step,--wrap=probe_load32,--wrap=probe_store32,--wrap=f_write,--wrap=f_read,--wrap=f_close,--wrap=f_sync,--wrap=crc32_update -o build-shell/tests/shell-z8
build-shell/tests/shell-z8 --z8-nor-tests >build-shell/z8-nor-test.log 2>&1
cat build-shell/z8-nor-test.log
