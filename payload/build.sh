#!/bin/sh
# Build-only: proven assembly bring-up -> freestanding C/FatFs island payload.
# Usage: ./build.sh [out.BIN] | ./build.sh --usb [out.BIN] | ./build.sh --shell [out.BIN]
#        ./build.sh --model zr --milestone-a [out.BIN]
#        ./build.sh z8 --milestone-a [out.BIN]  (also --model z8)
#        ./build.sh --model zr --milestone-b5 [out.BIN]
#        ./build.sh z8 --milestone-b5 [out.BIN]  (also --model z8)
#        ./build.sh --model zr --milestone-c [out.BIN]
#        ./build.sh z8 --milestone-c [out.BIN]  (also --model z8)
#        ./build.sh --model zr --milestone-n [out.BIN]
#        ./build.sh --model zr --nand-history-trial --milestone-n [out.BIN]
#        ./build.sh --model z8 --nand-history-trial --milestone-n [out.BIN]
#        ./build.sh --model z6iii --milestone-n [out.BIN]
#        ./build.sh --model z6iii --nand-history-trial --milestone-n [out.BIN]
set -e
cd "$(dirname "$0")"
CC=${CROSS_COMPILE:-aarch64-linux-gnu-}gcc
LD=${CROSS_COMPILE:-aarch64-linux-gnu-}ld
OBJCOPY=${CROSS_COMPILE:-aarch64-linux-gnu-}objcopy
OBJDUMP=${CROSS_COMPILE:-aarch64-linux-gnu-}objdump
NM=${CROSS_COMPILE:-aarch64-linux-gnu-}nm
SIZE=${CROSS_COMPILE:-aarch64-linux-gnu-}size
CFLAGS='-std=gnu11 -Os -ffreestanding -fno-builtin -nostdlib -mstrict-align -mgeneral-regs-only -fno-stack-protector -fno-pic -fno-pie -mbranch-protection=none -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables -fstack-usage -Wall -Wextra -Werror'
: "${PAYLOAD_DEV_EXTRACT:=0}" "${PAYLOAD_TEXT_SHELL:=0}"
: "${PAYLOAD_USB_WCID:=0}"
case "$PAYLOAD_USB_WCID" in 0|1) ;; *) exit 2 ;; esac
CFLAGS="$CFLAGS -DPAYLOAD_USB_WCID=$PAYLOAD_USB_WCID"
case "$PAYLOAD_DEV_EXTRACT:$PAYLOAD_TEXT_SHELL" in 0:0|0:1|1:0|1:1) ;; *) exit 2 ;; esac
CFLAGS="$CFLAGS -DPAYLOAD_SAP1=1 -DPAYLOAD_DEV_EXTRACT=$PAYLOAD_DEV_EXTRACT -DPAYLOAD_TEXT_SHELL=$PAYLOAD_TEXT_SHELL"
CFLAGS="$CFLAGS -DPAYLOAD_FLASH_SCRATCH_TRIAL=${PAYLOAD_FLASH_SCRATCH_TRIAL:-0}"
if [ "${PAYLOAD_FLASH_FILE+x}" = x ]; then
    case "$PAYLOAD_FLASH_FILE" in 0|1) ;; *) exit 2 ;; esac
    CFLAGS="$CFLAGS -DPAYLOAD_FLASH_FILE=$PAYLOAD_FLASH_FILE"
fi

model=z6iii
if [ "${1:-}" = --model ]; then
    case "${2:-}" in zr|z8|z6iii|zf|z5ii|z9|z50ii) model=$2 ;; *) printf '%s\n' 'model must be zr, z8, z6iii, zf, z5ii, z9 or z50ii' >&2; exit 2 ;; esac
    shift 2
elif [ "${1:-}" = z8 ]; then
    model=z8
    shift
fi
# Only an explicit trial invocation can enable the private NAND history writer.
PAYLOAD_NAND_HISTORY_QUALIFIED=0
PAYLOAD_NISI_QUALIFIED=0
if [ "${1:-}" = --nand-history-trial ]; then
    shift
    if { [ "$model" != zr ] && [ "$model" != z8 ] && [ "$model" != z6iii ] && [ "$model" != zf ] && [ "$model" != z5ii ] && [ "$model" != z9 ] && [ "$model" != z50ii ]; } || [ "${1:-}" != --milestone-n ]; then
        printf '%s\n' '--nand-history-trial requires --model zr|z8|z6iii|zf|z5ii|z9|z50ii and --milestone-n' >&2
        exit 2
    fi
    PAYLOAD_NAND_HISTORY_QUALIFIED=1
fi
export PAYLOAD_NAND_HISTORY_QUALIFIED PAYLOAD_NISI_QUALIFIED
CFLAGS="$CFLAGS -DPAYLOAD_NAND_HISTORY_QUALIFIED=$PAYLOAD_NAND_HISTORY_QUALIFIED -DPAYLOAD_NISI_QUALIFIED=$PAYLOAD_NISI_QUALIFIED"
if [ "${1:-}" = --milestone-a ] || [ "${1:-}" = --milestone-b5 ]; then
    milestone=${1#--}
    shift
    if [ "$#" -gt 1 ]; then printf '%s\n' 'expected at most one output path' >&2; exit 2; fi
    case "$model" in zr) define=PAYLOAD_MODEL_ZR; tag=ZR ;; z8) define=PAYLOAD_MODEL_Z8; tag=Z8 ;; z6iii) define=PAYLOAD_MODEL_Z6III; tag=Z6III ;; zf) define=PAYLOAD_MODEL_ZF; tag=ZF ;; z5ii) define=PAYLOAD_MODEL_Z5II; tag=Z5II ;; z9) define=PAYLOAD_MODEL_Z9; tag=Z9 ;; z50ii) define=PAYLOAD_MODEL_Z50II; tag=Z50II ;; esac
    sources=platform
    case "$milestone" in
        milestone-a) CFLAGS="$CFLAGS -DPAYLOAD_MILESTONE_A"; suffix=MILESTONE-A ;;
        milestone-b5)
            if { [ "$model" != zr ] && [ "$model" != z8 ] && [ "$model" != zf ] && [ "$model" != z5ii ] && [ "$model" != z9 ] && [ "$model" != z50ii ]; } || [ "${USB_PORTPARAM:-0}" != 0 ]; then
                printf '%s\n' 'B.5 requires --model zr|z8|zf|z5ii|z9|z50ii and USB_PORTPARAM=0' >&2; exit 2
            fi
            CFLAGS="$CFLAGS -DPAYLOAD_MILESTONE_B5 -DUSB_ENUM_ONLY -DUSB_PORTPARAM=0"
            sources='usb_enum_main platform memory usb/board usb/dwc3 usb/ep0'
            suffix=MILESTONE-B5 ;;
    esac
    CFLAGS="$CFLAGS -D$define"
    build_dir=build-$model-$milestone
    image=${1:-SAPPLED-$tag-$suffix.BIN}
    mkdir -p "$build_dir"
    $CC $CFLAGS -E -P -x c "link-$milestone.ld.S" -o "$build_dir/link.ld"
    $CC $CFLAGS -c entry.S -o "$build_dir/entry.o"
    objects="$build_dir/entry.o"
    for src in $sources; do
        obj="$build_dir/$(basename "$src").o"
        $CC $CFLAGS -fno-tree-loop-distribute-patterns -Iinclude -I. -c "$src.c" -o "$obj"
        objects="$objects $obj"
    done
    $LD -T "$build_dir/link.ld" -nostdlib -z noexecstack --gc-sections --print-gc-sections \
        -Map="$build_dir/payload.map" -o "$build_dir/payload.elf" \
        $objects 2>"$build_dir/link.log"
    $OBJCOPY -O binary "$build_dir/payload.elf" "$build_dir/payload.bin"
    $OBJDUMP -d "$build_dir/payload.elf" > "$build_dir/payload.asm"
    $NM -n -S "$build_dir/payload.elf" > "$build_dir/payload.symbols"
    $SIZE "$build_dir/payload.elf" > "$build_dir/size.txt"
    { "$CC" --version; printf '%s\n' "$CFLAGS"; } > "$build_dir/toolchain.txt"
    python3 pack_milestone_a.py "$build_dir/payload.elf" "$build_dir/payload.bin" "$image"
    cat "$build_dir/size.txt"
    exit 0
fi
if [ "$model" != z6iii ] && [ "${1:-}" != --milestone-c ] && [ "${1:-}" != --milestone-n ]; then
    printf '%s\n' 'ZR/Z8 support --milestone-a/--milestone-b5/--milestone-c; application profiles remain Z6III-only' >&2
    exit 2
fi
profile=fatfs
build_dir=build
payload=payload
default_image=SAPPLED-C.BIN
verify_mode=
link_profile=
if [ "${1:-}" = --milestone-c ] || [ "${1:-}" = --milestone-n ]; then
    milestone=$1
    shift
    if { [ "$milestone" = --milestone-c ] && [ "$model" != zr ] && [ "$model" != z8 ]; } || [ "${USB_PORTPARAM:-0}" != 0 ]; then
        printf '%s\n' 'milestone C requires --model zr|z8 and USB_PORTPARAM=0; milestone N requires USB_PORTPARAM=0' >&2; exit 2
    fi
    profile=shell
    case "$model" in
        zr) define=PAYLOAD_MODEL_ZR; tag=ZR; variant=C2; base=0x800200000 ;;
        z8) define=PAYLOAD_MODEL_Z8; tag=Z8; variant=C2; base=0x840200000 ;;
        z6iii) define=PAYLOAD_MODEL_Z6III; tag=Z6III; variant=N; base=0x840200000 ;;
        zf) define=PAYLOAD_MODEL_ZF; tag=ZF; variant=N; base=0x840200000 ;;
        z5ii) define=PAYLOAD_MODEL_Z5II; tag=Z5II; variant=N; base=0x840200000 ;;
        z9) define=PAYLOAD_MODEL_Z9; tag=Z9; variant=N; base=0x840200000 ;;
        z50ii) define=PAYLOAD_MODEL_Z50II; tag=Z50II; variant=N; base=0x840200000 ;;
    esac
    if [ "$milestone" = --milestone-n ]; then
        variant=N
        CFLAGS="$CFLAGS -DPAYLOAD_MILESTONE_N"
    fi
    build_dir=build-$model-milestone-$(printf '%s' "$variant" | tr 'A-Z' 'a-z')
    payload=$build_dir/payload
    default_image=SAPPLED-$tag-MILESTONE-$variant.BIN
    if [ "$PAYLOAD_NAND_HISTORY_QUALIFIED" = 1 ]; then default_image=SAPPLED-$tag-MILESTONE-$variant-HISTTRIAL.BIN; fi
    link_profile="--defsym=__shell_profile=1 --defsym=__${model}_profile=1 --defsym=__payload_base=$base"
    CFLAGS="$CFLAGS -D$define -DPAYLOAD_MILESTONE_C -DUSB_SHELL -include shell_ffconf.h -DUSB_PORTPARAM=0"
    if [ "$variant" = N ]; then
        CFLAGS="$CFLAGS -DNAND_BUILD_HASH_HEADER=\"$build_dir/nand_build_hash.h\""
        link_profile="$link_profile --defsym=__milestone_n=1"
    fi
elif [ "${1:-}" = --shell ]; then
    shift
    profile=shell
    build_dir=build-shell
    payload=payload-shell
    default_image=SAPPLED-C-SHELL.BIN
    verify_mode=--shell
    link_profile=--defsym=__shell_profile=1
    case "${USB_PORTPARAM:-0}" in 0|1) ;; *) exit 2 ;; esac
    CFLAGS="$CFLAGS -DPAYLOAD_MODEL_Z6III -DUSB_SHELL -include shell_ffconf.h -DUSB_PORTPARAM=${USB_PORTPARAM:-0}"
elif [ "${1:-}" = --usb ]; then
    shift
    profile=usb
    build_dir=build-usb
    payload=payload-usb
    default_image=SAPPLED-C-USB.BIN
    verify_mode=--usb
    case "${USB_PORTPARAM:-0}" in 0|1) ;; *) exit 2 ;; esac
    CFLAGS="$CFLAGS -DUSB_ENUM_ONLY -DUSB_PORTPARAM=${USB_PORTPARAM:-0}"
fi
mkdir -p "$build_dir"
if [ "$profile" = shell ] && [ "$model" = z6iii ] && [ "${variant:-}" != N ]; then python3 make_nand_build_hash.py; fi
if [ "${variant:-}" = N ]; then
    python3 make_nand_build_hash.py --model "$model" --output-dir "$build_dir"
fi
if [ "$model" != z6iii ] || [ "${variant:-}" = N ]; then python3 make_bringup.py "$build_dir" "--$model"
else python3 make_bringup.py "$build_dir"; fi
$CC $CFLAGS -c "$build_dir/bringup.S" -o "$build_dir/bringup.o"
$CC $CFLAGS -c entry.S -o "$build_dir/entry.o"
objects="$build_dir/bringup.o $build_dir/entry.o"
sources='main platform memory'
if [ "$profile" = usb ]; then
    sources="$sources usb/board usb/dwc3 usb/ep0"
elif [ "$profile" = shell ]; then
    sources="$sources sappatch patch_bundle patch_job patch_regions sha256 client_whiteboard client_framed client_framed_dispatch client_dev client_protocol client_dispatch client_card client_update client_shell"
    if [ "${PAYLOAD_FLASH_SCRATCH_TRIAL:-0}" = 1 ]; then sources="$sources client_flash_trial"; fi
    if [ "${variant:-}" = N ] && [ "${PAYLOAD_FLASH_FILE:-1}" = 1 ]; then
        sources="$sources client_flash_file"
    fi
    if [ "${PAYLOAD_FLASH_SCRATCH_TRIAL:-0}" = 1 ] || { [ "${variant:-}" = N ] && [ "${PAYLOAD_FLASH_FILE:-1}" = 1 ]; }; then
        sources="$sources client_flash_seq"
    fi
    if [ "${variant:-}" = N ]; then sources="$sources nand_history history_mixed"; fi
    python3 vendor_fatfs.py --check
    $CC $CFLAGS -c probe_trap.S -o "$build_dir/probe_trap.o"
    $CC $CFLAGS -c cpu_fast.S -o "$build_dir/cpu_fast.o"
    objects="$objects $build_dir/probe_trap.o $build_dir/cpu_fast.o"
    if [ "${variant:-}" = N ] || { { [ "$model" = zr ] || [ "$model" = z8 ]; } && [ "$PAYLOAD_DEV_EXTRACT" = 1 ]; }; then
        $CC $CFLAGS -c cpu_secondary.S -o "$build_dir/cpu_secondary.o"
        objects="$objects $build_dir/cpu_secondary.o"
        sources="$sources cpu_zr"
    fi
    blk_src=nvme_c
    if [ "$model" = zf ] || [ "$model" = z5ii ] || [ "$model" = z50ii ]; then blk_src=sd_c; fi
    if { [ "$model" = zr ] || [ "$model" = z8 ]; } && [ "${variant:-}" != N ]; then
        sources="$sources usb/board usb/dwc3 usb/ep0 usb/bulk usb/cdc shell probe crc32 nor $blk_src diskio fatfs/ff fatfs/ffunicode perf"
        if [ "$model" = zr ]; then
            sources="$sources inp inp_glue noc_glue regtable"
        else
            sources="$sources inp inp_glue"
        fi
    else
        sources="$sources usb/board usb/dwc3 usb/ep0 usb/bulk usb/cdc shell probe crc32 nor $blk_src diskio fatfs/ff fatfs/ffunicode perf nf_init nand nand_job nand_scan scout scout_report nand_write nand_write_hw nand_ftl"
    fi
else
    python3 vendor_fatfs.py --check
    sources="$sources nvme_c diskio fatfs/ff fatfs/ffunicode"
fi
for src in $sources; do
    obj="$build_dir/$(basename "$src").o"
    if [ "$profile" = shell ] && [ "$src" = fatfs/ff ]; then obj="$build_dir/shell_ff.o"; fi
    $CC $CFLAGS -fno-tree-loop-distribute-patterns -Iinclude -Ifatfs -I. -c "$src.c" -o "$obj"
    objects="$objects $obj"
done
$LD $link_profile -T link.ld -nostdlib -z noexecstack --gc-sections --print-gc-sections -Map="$build_dir/payload.map" \
    -o "$payload.elf" $objects 2>"$build_dir/link.log"
$OBJCOPY -O binary "$payload.elf" "$payload.bin"
$OBJDUMP -d "$payload.elf" > "$build_dir/payload.asm"
$NM -n -S "$payload.elf" > "$build_dir/payload.symbols"
$SIZE "$payload.elf" > "$build_dir/size.txt"
{ "$CC" --version; printf '%s\n' "$CFLAGS"; } > "$build_dir/toolchain.txt"
if [ "$model" != z6iii ] || [ "${variant:-}" = N ]; then
    python3 pack_milestone_a.py "$payload.elf" "$payload.bin" "${1:-$default_image}"
else
    python3 ../splice_island.py "$payload.bin" "${1:-$default_image}"
    python3 verify_build.py $verify_mode "${1:-$default_image}"
fi
cat "$build_dir/size.txt"
