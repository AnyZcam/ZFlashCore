/* Shared by the full images and the direct-entry milestones. Offsets are
 * relative to the model's SAPP destination; the image includes its header. */
__sapp_image_limit = 0x50000;
/* ZR's active NVMe pages are in the port-2 PRP area at +0x80000.
 * Its display profile uses +0x100000..+0x4e8000 for the framebuffer. */
__zr_display_fb_start = 0x800300000;
__zr_display_fb_end = 0x8006e8000;
__sapp_usb_offset = 0x500000;
__sapp_usb_bytes = 0x20000;
__sapp_nor_offset = __sapp_usb_offset + __sapp_usb_bytes;
__sapp_nor_bytes = 0x20000;
