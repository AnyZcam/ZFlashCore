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
    ram PT_LOAD FLAGS(6);
    stack PT_GNU_STACK FLAGS(6);
}
SECTIONS
{
    . = PAYLOAD_LOAD_ADDRESS + PAYLOAD_BODY_OFFSET;
    .text : { KEEP(*(.text.c_entry)) *(.text .text.*) } :code
    .rodata : { KEEP(*(.rodata.model_profile)) *(.rodata .rodata.*) } :code
    ASSERT(. <= PAYLOAD_LOAD_ADDRESS + 0x2000, "milestone code overlaps vectors")
    . = PAYLOAD_LOAD_ADDRESS + 0x2000;
    .vectors : { KEEP(*(.vectors)) } :code
    __vectors = ADDR(.vectors);
    __vectors_end = .;
    .data : { *(.data .data.*) } :ram
    __image_end = .;
    .bss (NOLOAD) : {
        . = ALIGN(8);
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :ram
    ASSERT(__bss_end <= PAYLOAD_LOAD_ADDRESS + 0x3000, "milestone BSS overlaps stack")
    . = PAYLOAD_LOAD_ADDRESS + 0x3000;
    .stack (NOLOAD) : {
        __stack_bottom = .;
        . += 0x1000;
        __stack_top = .;
    } :ram
    /DISCARD/ : { *(.comment .note.* .eh_frame*) }
}
ASSERT(__vectors % 0x800 == 0 && SIZEOF(.vectors) == 0x800, "EL3 vector layout")
ASSERT(__image_end - PAYLOAD_LOAD_ADDRESS <= __sapp_image_limit, "SAPP size limit")
ASSERT(_start == PAYLOAD_LOAD_ADDRESS + PAYLOAD_BODY_OFFSET, "SAPP stub target")
