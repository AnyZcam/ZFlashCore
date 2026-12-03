#!/bin/sh
# Native synthetic fixtures; never execute the AArch64 payload or open media.
set -eu
cd "$(dirname "$0")"
mkdir -p build/tests
HOST_CC=${HOST_CC:-cc}
TEST_FLAGS='-std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer -fsanitize=address,undefined -DNVME_HOST_TEST -DNVME_POLL_CAP=256'
$HOST_CC $TEST_FLAGS -Ifatfs -I. -Dmain=payload_main -c main.c -o build/tests/app.o
$HOST_CC $TEST_FLAGS -Ifatfs -I. tests/offline.c nvme_c.c diskio.c fatfs/ff.c fatfs/ffunicode.c \
    build/tests/app.o -o build/tests/offline
build/tests/offline >build/offline-test.log 2>&1
cat build/offline-test.log
