#include "model_profile.h"
INCLUDE "image_layout.ld"
OUTPUT_ARCH(aarch64)
ENTRY(_start)
__sapp_destination = PAYLOAD_LOAD_ADDRESS;
__sapp_discriminator = PAYLOAD_SAPP_DISCRIMINATOR;
__sapp_header_offset = PAYLOAD_HEADER_OFFSET;
__sapp_body_offset = PAYLOAD_BODY_OFFSET;
PHDRS
{
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    stack PT_LOAD FLAGS(6);
    vectors PT_LOAD FLAGS(5);
    bss PT_LOAD FLAGS(6);
    usb PT_LOAD FLAGS(6);
    noexec PT_GNU_STACK FLAGS(6);
}
SECTIONS
{
    . = PAYLOAD_LOAD_ADDRESS + PAYLOAD_BODY_OFFSET;
    .text : { KEEP(*(.text.c_entry)) *(.text .text.*) } :code
    .rodata : { KEEP(*(.rodata.model_profile)) *(.rodata .rodata.*) } :code
    .data : { *(.data .data.*) } :data
    __low_image_end = .;
    ASSERT(. <= PAYLOAD_LOAD_ADDRESS + 0x10000, "B.5 code overlaps stack")
    . = PAYLOAD_LOAD_ADDRESS + 0x10000;
    .stack (NOLOAD) : {
        __stack_bottom = .;
        . += 0x4000;
        __stack_top = .;
    } :stack
    . = PAYLOAD_LOAD_ADDRESS + 0x16000;
    .vectors : { KEEP(*(.vectors)) } :vectors
    __vectors = ADDR(.vectors);
    __vectors_end = .;
    __image_end = .;
    . = PAYLOAD_LOAD_ADDRESS + 0x18000;
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :bss
    ASSERT(__bss_end <= PAYLOAD_LOAD_ADDRESS + 0x20000, "B.5 BSS limit")
    . = PAYLOAD_LOAD_ADDRESS + __sapp_usb_offset;
    .usb_dma (NOLOAD) : {
        __usb_dma_start = .;
        . += __sapp_usb_bytes;
        __usb_dma_end = .;
    } :usb
    /DISCARD/ : { *(.comment .note.* .eh_frame*) }
}
ASSERT(__vectors % 0x800 == 0 && SIZEOF(.vectors) == 0x800, "EL3 vector layout")
ASSERT(__stack_top == PAYLOAD_C_STACK_TOP, "B.5 full-map stack")
ASSERT(__bss_end <= __usb_dma_start, "B.5 CPU/USB overlap")
ASSERT(__image_end - PAYLOAD_LOAD_ADDRESS <= __sapp_image_limit, "SAPP size limit")
ASSERT(_start == PAYLOAD_LOAD_ADDRESS + PAYLOAD_BODY_OFFSET, "SAPP stub target")
/* Explicit known stock intervals from p4; not the old blanket 4MiB ban. */
#define DISJOINT(a,b,c,d) ((b) <= (c) || (d) <= (a))
#define STOCK_CLEAR(a,b) (DISJOINT(a,b,0x800000000,0x80000ec88) && DISJOINT(a,b,0x80001da00,0x80001fa00) && DISJOINT(a,b,0x80016c000,0x800172000) && DISJOINT(a,b,0x800280000,0x800300000))
ASSERT(STOCK_CLEAR(PAYLOAD_LOAD_ADDRESS, __bss_end), "B.5 image/stock overlap")
ASSERT(STOCK_CLEAR(__usb_dma_start, __usb_dma_end), "B.5 USB/stock overlap")
ASSERT(DISJOINT(__usb_dma_start, __usb_dma_end, __zr_display_fb_start, __zr_display_fb_end),
       "B.5 USB overlaps ZR display framebuffer")
