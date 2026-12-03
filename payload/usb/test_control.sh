#!/bin/sh
# Native debug1 test. Pass --baseline before edits to record rev18 behavior.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-shell/tests
baseline=
if [ "${1:-}" = --baseline ]; then baseline=-DCONTROL_EXPECT_DTR; fi
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DUSB_HOST_TEST -DUSB_SHELL -DPAYLOAD_TEXT_SHELL=1 -DPAYLOAD_MODEL_ZR $baseline -I. \
    usb/test_control.c usb/board.c usb/dwc3.c usb/ep0.c usb/bulk.c usb/cdc.c client_whiteboard.c perf.c crc32.c \
    -o build-shell/tests/control
build-shell/tests/control
