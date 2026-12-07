PROVIDE(__payload_base = 0x840200000);
INCLUDE "image_layout.ld"
/* ZR MAIN rejects the low 0x800... band for NF. Milestone N retains the
 * stock-accepted CPU 0x840250040 -> DMA 0x80250040 pair (user-approved). */
__nand_base = DEFINED(__milestone_n) ? 0x840250000 : __payload_base+0x50000;
OUTPUT_ARCH(aarch64)
ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); usb_dma PT_LOAD FLAGS(6); nand_dma PT_LOAD FLAGS(6); nor_stage PT_LOAD FLAGS(6); card_stage PT_LOAD FLAGS(6); }
SECTIONS {
    . = (__payload_base + 0x1600);
    __image_start = .;
    /* Rev33: place nand.o in the existing low code reservation. No RAM,
     * stack, scratch, USB/NF DMA or high-code boundary moves. */
    .text : { KEEP(*bringup.o(.text))
        /* Milestone N boot helpers fit below the stack in the low code area. */
        *nf_init.o(.text.nf_boot_configure .text.nf_clock)
        *(EXCLUDE_FILE (*client_*.o *patch_bundle.o *history_mixed.o *nor.o *nand_history.o *patch_job.o *sappatch.o *patch_regions.o *sha256.o *bulk.o *cdc.o *crc32.o *cpu_fast.o *cpu_zr.o *perf.o *nf_init.o *nand_job.o *nand_scan.o *nand_write.o *nand_ftl.o *scout_report.o *shell_ff.o *inp.o *inp_glue.o) .text*) *(.ftl_code_l) } :code
    .rodata : ALIGN(8) { *(EXCLUDE_FILE (*client_*.o *patch_bundle.o *history_mixed.o *nor.o *nand_history.o *patch_job.o *sappatch.o *patch_regions.o *sha256.o *bulk.o *cdc.o *crc32.o *cpu_fast.o *cpu_zr.o *perf.o *nf_init.o *nand_job.o *nand_scan.o *nand_write.o *nand_ftl.o *scout_report.o *shell_ff.o *inp.o *inp_glue.o) .rodata*) } :code
    .data : ALIGN(8) { *(.data*) } :data
    __low_image_end = .;
    /* rev21 shell BSS uses a separate, bounded reservation above vectors.
     * Low code ends below the unchanged stack. Default profiles keep
     * their historical placement and image bytes. Physical RAM remains an
     * inherited-layout assumption, not a new live memory qualification. */
    . = DEFINED(__shell_profile) ? (__payload_base + 0x18000) : .;
    .bss (NOLOAD) : ALIGN(8) {
        __bss_start = .; *shell.o(.bss.nor_dump_buffer) *diskio.o(.bss.bounce) *nvme_c.o(.bss.io_prp_list*) *(.bss*) *(COMMON); . = ALIGN(8); __bss_end = .;
    } :data
    __stack_bottom = (__payload_base + 0x10000);
    __stack_top = (__payload_base + 0x14000);
    __asm_scratch = (__payload_base + 0x15000);
    __qstate = (__payload_base + 0x15100);
    __vectors = (__payload_base + 0x16000);
    __vectors_end = (__payload_base + 0x16800);
    /* Executable FTL slices in unused gaps between stack_top/asm_scratch and
     * qstate+0x30/vectors; zero RAM, stack, scratch, QSTATE or vector moves. */
    .ftl_code_a (__payload_base + 0x14000) : { *(.ftl_code_a) *(.ftl_ro_a) *(.nor_probe_a) } :code
    ASSERT(ADDR(.ftl_code_a)>=__stack_top && ADDR(.ftl_code_a)+SIZEOF(.ftl_code_a)<=__asm_scratch,
           "FTL code A overlaps stack or asm scratch")
    .ftl_code_b (__payload_base + 0x15130) : { *(.ftl_code_b) *(.ftl_ro_b) } :code
    ASSERT(ADDR(.ftl_code_b)>=__qstate+0x30 && ADDR(.ftl_code_b)+SIZEOF(.ftl_code_b)<=__vectors,
           "FTL code B overlaps QSTATE or vectors")
    /* Rev43: ordinary executable bytes in the unused gap after the actual
     * 2KiB runtime vector table and before shell BSS. No vector stores here. */
    .shell_stream (__payload_base + 0x16800) : { *(.shell_stream) *(.nor_probe_stream) } :code
    ASSERT(ADDR(.shell_stream)>=__vectors_end && ADDR(.shell_stream)+SIZEOF(.shell_stream)<=(__payload_base + 0x18000),
           "stream code overlaps vectors or BSS")
    /* Dedicated operator scratch page, never used by the payload or DMA.
     * Absolute reservation only: no file bytes, no automatic initialization. */
    .ftl_code_c (DEFINED(__shell_profile) ? ALIGN(__bss_end, 8) : (__payload_base + 0x1ff40)) : { *(.ftl_code_c) *(.ftl_ro_c) *nand_ftl.o(.rodata*) *(.nor_probe_c) *(.info_c)
        *scout_report.o(.text* .rodata*)
        . = ALIGN(4); } :code
    __probe_scratch_start = (__payload_base + 0x20000);
    __probe_scratch_end = (__payload_base + 0x21000);
    ASSERT(!SIZEOF(.ftl_code_c) || (ADDR(.ftl_code_c)>=__bss_end && ADDR(.ftl_code_c)+SIZEOF(.ftl_code_c)<=__probe_scratch_start),
           "FTL code C overlaps BSS or probe scratch")
    /* Reservation inventory: RUNLOG.md + pinned z6iii_nvme_b.S.
     * Includes entire zeroed areas, not merely the active queue contents. */
    __nvme_ident_start = 0x80001da00; __nvme_ident_end = 0x80001fa00;
    __nvme_queues_start = 0x80016c000; __nvme_queues_end = 0x800172000;
    __nvme_log_start = 0x800280000; __nvme_log_end = 0x800281000;
    __nvme_read_start = 0x800290000; __nvme_read_end = 0x800291000;
    /* Port 2 PRP-list base and its full nominal per-port spacing. */
    __nvme_prp_start = 0x800280000; __nvme_prp_end = 0x800300000;
    /* rev25 executable extension in the existing high reservation, beyond
     * probe scratch and below USB DMA. File padding crosses runtime BSS/
     * stack only during loader load; bring-up initializes them before use. */
    .usb_fast (__payload_base + 0x21000) : {
        /* Keep NOR and patch code in the growable file-backed span, clear
         * of the stack and the BSS-to-probe-scratch gap on every profile. */
        KEEP(*(.client_caps)) *client_*.o(.text* .rodata*) *patch_bundle.o(.text* .rodata*) *history_mixed.o(.text* .rodata*)
        *nor.o(.text* .rodata*) *(.patch_ui) *(.patch_ftl)
        /* Measure the complete offline-qualified record codec before a live backend is enabled. */
        KEEP(*nand_history.o(.text* .rodata*))
        *patch_job.o(.text* .rodata*) *patch_regions.o(.text* .rodata*)
        /* Immutable-record validation uses the existing high code space. */
        *(.scout_validation)
        *bulk.o(.text* .rodata*) *cdc.o(.text* .rodata*) *crc32.o(.text* .rodata*)
        *cpu_fast.o(.text* .rodata*) *cpu_zr.o(.text* .rodata*) *perf.o(.text* .rodata*)
        *nf_init.o(.text* .rodata*) *nand_job.o(.text* .rodata*) *nand_scan.o(.text* .rodata*) *nand_write.o(.text* .rodata*) *(.ftl_code_u) *nand_ftl.o(.text*) *sappatch.o(.text* .rodata*) *sha256.o(.text* .rodata*) *shell_ff.o(.text* .rodata*)
        *inp.o(.text* .rodata*) *inp_glue.o(.text* .rodata*)
        *(.info_code) *(.info_ro)
        . = (DEFINED(__zr_profile) || DEFINED(__z8_profile) || DEFINED(__z6iii_profile) || DEFINED(__zf_profile) || DEFINED(__z5ii_profile) || DEFINED(__z9_profile) || DEFINED(__z50ii_profile)) ? ALIGN(4) : .;
    } :code
    __image_end = SIZEOF(.usb_fast) ? ADDR(.usb_fast)+SIZEOF(.usb_fast) : __low_image_end;
    /* Former NOR staging range. A separate buffer keeps foreground reads away
     * from live USB slots and the flash trial's frozen whole-unit source. */
    .card_read (__payload_base + 0x60000) (NOLOAD) : { *(.card_read) } :card_stage
    ASSERT(SIZEOF(.card_read)<=0x10000 && ADDR(.card_read)>=__image_end &&
           (ADDR(.card_read)>=__nand_base+0x10000 || ADDR(.card_read)+SIZEOF(.card_read)<=__nand_base) &&
           ADDR(.card_read)+SIZEOF(.card_read)<=__payload_base+__sapp_usb_offset &&
           (ADDR(.card_read)+SIZEOF(.card_read)<=__nvme_prp_start || ADDR(.card_read)>=__nvme_prp_end) &&
           (ADDR(.card_read)+SIZEOF(.card_read)<=__zr_display_fb_start || ADDR(.card_read)>=__zr_display_fb_end),
           "foreground card buffer outside free RAM")
    .usb_dma (__payload_base + __sapp_usb_offset) (NOLOAD) : {
        __usb_dma_start = .; . += __sapp_usb_bytes; __usb_dma_end = .;
    } :usb_dma
    /* rev31 exclusive NF slot, retained evidence and serial sink staging.
     * Includes the whole64KiB proposal; physical NF reachability is qualified
     * by the guarded first-read ladder, not by this reservation assertion. */
    .nand_memory (__nand_base) (NOLOAD) : {
        __nand_dma_start = .; KEEP(*(.nand_memory));
        . = (DEFINED(__zr_profile) || DEFINED(__z8_profile) || DEFINED(__z6iii_profile) || DEFINED(__zf_profile) || DEFINED(__z5ii_profile) || DEFINED(__z9_profile) || DEFINED(__z50ii_profile)) ? __nand_dma_start+0x10000 : .; __nand_dma_end = .;
    } :nand_dma
    /* Separate whole-unit CPU staging. Never lend/alias the NAND arena or
     * USB RX slots; no active DMA owns this buffer. No file-image growth. */
    .nor_upload (__payload_base + __sapp_nor_offset) (NOLOAD) : {
        __nor_upload_start = .; KEEP(*(.nor_upload));
        . = (DEFINED(__zr_profile) || DEFINED(__z8_profile) || DEFINED(__z6iii_profile) || DEFINED(__zf_profile) || DEFINED(__z5ii_profile) || DEFINED(__z9_profile) || DEFINED(__z50ii_profile)) ? __nor_upload_start+__sapp_nor_bytes : .; __nor_upload_end = .;
    } :nor_stage
    ASSERT(!DEFINED(__shell_profile) || SIZEOF(.nor_upload)==__sapp_nor_bytes,
           "NOR upload reservation changed")
    ASSERT((__nor_upload_start>=__nand_dma_end || __nor_upload_end<=__nand_dma_start) && __nor_upload_start>=__usb_dma_end &&
           __nor_upload_start>=__image_end,"NOR staging overlaps existing allocations")
    __loader_reserved_start = 0x800000000; __loader_reserved_end = (DEFINED(__zr_profile) || DEFINED(__z8_profile) || DEFINED(__z6iii_profile) || DEFINED(__zf_profile) || DEFINED(__z5ii_profile) || DEFINED(__z9_profile) || DEFINED(__z50ii_profile)) ? 0x80000ec88 : 0x800400000;
    ASSERT(!DEFINED(__shell_profile) || (__nand_dma_start==__nand_base && __nand_dma_end==__nand_base+0x10000),
           "NAND arena size or position changed")
    ASSERT((__nand_dma_end<=__usb_dma_start || __usb_dma_end<=__nand_dma_start) &&
           __nand_dma_start>=__payload_base+__sapp_image_limit &&
           __nand_dma_start>=__bss_end && __nand_dma_start>=__stack_top &&
           __nand_dma_start>=__vectors_end && __nand_dma_start>=__probe_scratch_end &&
           __nand_dma_start>=__qstate+0x30 && __nand_dma_start>=__asm_scratch+0x100 &&
           __nand_dma_start>=__nvme_ident_end && __nand_dma_start>=__nvme_queues_end &&
           (__nand_dma_end<=__nvme_log_start || __nand_dma_start>=__nvme_log_end) && (__nand_dma_end<=__nvme_read_start || __nand_dma_start>=__nvme_read_end) &&
           __nand_dma_start>=__loader_reserved_end,"NAND arena overlaps an existing reservation")
    ASSERT(_start == (__payload_base + 0x1600), "island entry moved")
    ASSERT(__low_image_end <= __stack_bottom, "low code overlaps 16KiB stack reservation")
    ASSERT(__image_end<=__payload_base+__sapp_image_limit, "SAPP image exceeds file limit")
    ASSERT(ADDR(.usb_fast)>=__probe_scratch_end &&
           ADDR(.usb_fast)+SIZEOF(.usb_fast)<=__payload_base+__sapp_image_limit,
           "high code outside SAPP image window")
    ASSERT(DEFINED(__shell_profile) ? (__bss_start == (__payload_base + 0x18000) && __bss_end <= __probe_scratch_start) :
           (__bss_end <= __stack_bottom), "BSS overlaps reserved memory")
    ASSERT((__bss_start & 7) == 0 && (__bss_end & 7) == 0, "BSS zeroing alignment")
    ASSERT((__usb_dma_start & 0xfff) == 0, "USB DMA arena alignment")
    ASSERT(SIZEOF(.usb_dma)==__sapp_usb_bytes && __usb_dma_start>=__payload_base+__sapp_image_limit,
           "USB DMA size or image overlap")
    ASSERT(__usb_dma_start >= __bss_end && __usb_dma_start >= __stack_top,
           "USB overlaps image/BSS/stack, including FatFs bounce")
    ASSERT(__usb_dma_start >= __asm_scratch + 0x100 && __usb_dma_start >= __qstate + 0x30,
           "USB overlaps assembly scratch/QSTATE")
    ASSERT(__usb_dma_start >= __vectors_end, "USB overlaps exception vectors")
    ASSERT(__probe_scratch_start >= __vectors_end && __probe_scratch_end <= __usb_dma_start,
           "probe scratch overlaps vectors or USB DMA")
    ASSERT(__usb_dma_start >= __nvme_ident_end && __usb_dma_start >= __nvme_queues_end &&
           (__usb_dma_end <= __nvme_log_start || __usb_dma_start >= __nvme_log_end) && (__usb_dma_end <= __nvme_read_start || __usb_dma_start >= __nvme_read_end),
           "USB overlaps NVMe queues/identify/log/read memory")
    __sapp_destination = __payload_base;
    __sapp_header_offset = 0x1500; __sapp_body_offset = 0x1600;
    __sapp_discriminator = DEFINED(__z9_profile) ? 1 : DEFINED(__z50ii_profile) ? 5 : DEFINED(__z5ii_profile) ? 7 : DEFINED(__zf_profile) ? 3 : DEFINED(__z8_profile) ? 2 : DEFINED(__zr_profile) ? 6 : 4;
    ASSERT(__payload_base >= __loader_reserved_end && __payload_base >= __nvme_ident_end &&
           __payload_base >= __nvme_queues_end, "image overlaps stock low data")
    ASSERT((__nor_upload_end <= __nvme_log_start || __nor_upload_start >= __nvme_log_end) &&
           (__nor_upload_end <= __nvme_read_start || __nor_upload_start >= __nvme_read_end),
           "NOR reservation overlaps stock log/read buffers")
    ASSERT((__usb_dma_end<=__nvme_prp_start || __usb_dma_start>=__nvme_prp_end) &&
           (__nor_upload_end<=__nvme_prp_start || __nor_upload_start>=__nvme_prp_end) &&
           (__nand_dma_end<=__nvme_prp_start || __nand_dma_start>=__nvme_prp_end) &&
           (__payload_base+__sapp_image_limit<=__nvme_prp_start || __payload_base>=__nvme_prp_end),
           "SAPP or storage reservation overlaps stock NVMe PRP area")
    ASSERT(__nor_upload_end<=__zr_display_fb_start || __usb_dma_start>=__zr_display_fb_end,
           "USB or NOR reservation overlaps ZR display framebuffer")
    /* Secondary core EL3 stack (16KiB), SD ADMA2 table (4KiB on Zf), and
     * shared 4xNOR_UNIT EG ring (NOLOAD, zero file growth, clear of all arenas). */
    .cpu1_stack (__payload_base + 0x540000) (NOLOAD) : {
        __cpu1_stack_bottom = .;
        . = ((DEFINED(__zr_profile) || DEFINED(__z8_profile) || DEFINED(__z6iii_profile) || DEFINED(__zf_profile) || DEFINED(__z5ii_profile) || DEFINED(__z9_profile) || DEFINED(__z50ii_profile)) && DEFINED(__milestone_n)) ? __cpu1_stack_bottom + 0x4000 : .;
        __cpu1_stack_top = .;
    } :NONE
    .sd_adma (__payload_base + 0x544000) (NOLOAD) : {
        __sd_adma_start = .;
        KEEP(*(.sd_adma));
        __sd_adma_end = .;
    } :NONE
    .flash_eg_ring (__payload_base + 0x550000) (NOLOAD) : {
        __flash_eg_ring_start = .;
        KEEP(*(.flash_eg_ring));
        __flash_eg_ring_end = .;
    } :NONE
    ASSERT(!SIZEOF(.cpu1_stack) || ((__cpu1_stack_top & 15) == 0 &&
           __cpu1_stack_bottom >= __nor_upload_end &&
           (__cpu1_stack_bottom >= __nand_dma_end || __cpu1_stack_top <= __nand_dma_start)),
           "CPU1 stack misaligned or overlaps existing reservations")
    ASSERT(!SIZEOF(.sd_adma) || ((__sd_adma_start & 0xfff) == 0 &&
           SIZEOF(.sd_adma) <= 0x1000 &&
           __sd_adma_start >= __cpu1_stack_top && __sd_adma_end <= __flash_eg_ring_start &&
           __sd_adma_start >= __nor_upload_end),
           "SD ADMA2 table misaligned or overlaps existing reservations")
    ASSERT(!SIZEOF(.flash_eg_ring) || ((__flash_eg_ring_start & 0xfff) == 0 &&
           __flash_eg_ring_start >= __cpu1_stack_top && __flash_eg_ring_start >= __nor_upload_end &&
           (__flash_eg_ring_start >= __nand_dma_end || __flash_eg_ring_end <= __nand_dma_start) &&
           (__flash_eg_ring_end <= __nvme_prp_start || __flash_eg_ring_start >= __nvme_prp_end) &&
           (__flash_eg_ring_end <= __zr_display_fb_start || __flash_eg_ring_start >= __zr_display_fb_end)),
           "EG parallel ring misaligned or overlaps existing reservations")
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
