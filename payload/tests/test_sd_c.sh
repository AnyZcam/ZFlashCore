#!/bin/sh
# Native synthetic F_SDH30 SDHCI + ADMA2 unit tests; no camera or physical MMIO.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-shell/tests
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DPAYLOAD_MODEL_ZF -DPAYLOAD_MILESTONE_N -DSD_HOST_TEST \
    -I. tests/test_sd_c.c -o build-shell/tests/sd_c
build-shell/tests/sd_c > build-shell/sd-c-test.log 2>&1
cat build-shell/sd-c-test.log
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DPAYLOAD_MODEL_Z5II -DPAYLOAD_MILESTONE_N -DSD_HOST_TEST \
    -I. tests/test_sd_c.c -o build-shell/tests/sd_c_z5ii
build-shell/tests/sd_c_z5ii > build-shell/sd-c-z5ii-test.log 2>&1
cat build-shell/sd-c-z5ii-test.log
