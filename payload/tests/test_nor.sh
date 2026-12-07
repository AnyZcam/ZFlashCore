#!/bin/sh
# Native synthetic controller/array only; no camera or physical MMIO.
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
    -DPAYLOAD_MODEL_Z8 \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-z8
build-shell/tests/nor-z8 > build-shell/nor-z8-test.log 2>&1
cat build-shell/nor-z8-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_Z6III \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-z6iii
build-shell/tests/nor-z6iii > build-shell/nor-z6iii-test.log 2>&1
cat build-shell/nor-z6iii-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_ZF -DPAYLOAD_NOR_RW265 \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-zf
build-shell/tests/nor-zf > build-shell/nor-zf-test.log 2>&1
cat build-shell/nor-zf-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_Z5II -DPAYLOAD_NOR_RW265 \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-z5ii
build-shell/tests/nor-z5ii > build-shell/nor-z5ii-test.log 2>&1
cat build-shell/nor-z5ii-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DNOR_HOST_TEST -DNOR_CMD_SLICES=8 \
    -DNOR_PROGRAM_SLICES=16 -DNOR_ERASE_SLICES=32 -DNOR_SETTLE_SLICES=2 \
    -DPAYLOAD_MODEL_Z9 -DPAYLOAD_NOR_RW265 \
    -I. nor.c client_whiteboard.c crc32.c tests/nor_model.c tests/test_nor.c -o build-shell/tests/nor-z9
build-shell/tests/nor-z9 > build-shell/nor-z9-test.log 2>&1
cat build-shell/nor-z9-test.log
