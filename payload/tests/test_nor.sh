#!/bin/sh
# Native synthetic controller/array only; no device or physical MMIO.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-shell/tests
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_ZR -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor
build-shell/tests/nor > build-shell/nor-test.log 2>&1
cat build-shell/nor-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_m1 \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-m1
build-shell/tests/nor-m1 > build-shell/nor-m1-test.log 2>&1
cat build-shell/nor-m1-test.log
