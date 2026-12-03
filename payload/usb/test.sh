#!/bin/sh
# Offline native MMIO model, never a device/controller emulator or live test.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build-usb/tests
${HOST_CC:-cc} -std=gnu11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer \
    -fsanitize=address,undefined -DUSB_HOST_TEST -I. \
    usb/test_usb.c usb/board.c usb/dwc3.c usb/ep0.c -o build-usb/tests/usb
build-usb/tests/usb >build-usb/offline-test.log 2>&1
cat build-usb/offline-test.log
python3 usb/verify_usb.py
