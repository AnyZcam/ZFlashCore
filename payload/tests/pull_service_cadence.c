/* Native NVMe queue and RAM card. Compile with the trial's nvme_c.c. */
#include "tests/shell_storage.c"
#include "shell.h"

static unsigned complete_after_poll;
static u64 in_service_ticks;
int client_card_file_io(void) { return 0; }
int shell_patch_active(void) { return 0; }
void patch_control_point(void) { abort(); }
uint32_t perf_clock(void) { return 0; }
void nand_usb_account(uint32_t begin) { (void)begin; }
void shell_fixture_usb_poll(void) {
    ticks += in_service_ticks;
    if (complete_after_poll && --complete_after_poll == 0) finish(1, 1);
}

static void read_eight_kib(unsigned expected_services) {
    static unsigned char buffer[8192] __attribute__((aligned(4096)));
    unsigned before = shell_fixture_hooks();
    unsigned lba = part + 32 + 2*fatsz;
    assert(blk_read(lba, 16, buffer) == NVME_OK);
    assert(nvme_dma_retired() && shell_fixture_hooks() - before == expected_services);
    assert(!memcmp(buffer, media + (size_t)lba*512, sizeof buffer));
}

int main(void) {
    const u64 ms = PAYLOAD_COUNTER_TICKS_MS;
    shell_fixture_init();
    shell_fixture_usb_enabled = 1;
    read_eight_kib(1); read_eight_kib(1);    /* ordinary, unscoped calls */
    nvme_card_pull_read(1);
    read_eight_kib(1); read_eight_kib(0);    /* first poll even at tick zero */
    ticks = ms-1; read_eight_kib(0);
    ticks = ms; read_eight_kib(1);           /* deadline across several commands */
    ticks = ms+1; read_eight_kib(0);
    nvme_card_pull_read(0); read_eight_kib(1);

    nvme_card_pull_read(1); ticks = UINT64_MAX-11; read_eight_kib(1);
    ticks += ms-1; read_eight_kib(0);       /* unsigned counter wrap */
    ++ticks; read_eight_kib(1);
    nvme_card_pull_read(0);

    /* Long service, then a short gap: the deadline starts at the return. */
    nvme_card_pull_read(1);
    ticks = UINT64_MAX - ms/2;
    in_service_ticks = ms+1; read_eight_kib(1); in_service_ticks = 0;
    ticks += ms-1; read_eight_kib(0);
    ++ticks; read_eight_kib(1);
    nvme_card_pull_read(0);

    /* Long service, then a short gap: the deadline starts at the return. */
    nvme_card_pull_read(1);
    ticks = UINT64_MAX - ms/2;
    in_service_ticks = ms+1; read_eight_kib(1); in_service_ticks = 0;
    ticks += ms-1; read_eight_kib(0);
    ++ticks; read_eight_kib(1);
    nvme_card_pull_read(0);

    nvme_card_pull_read(1);
    read_eight_kib(1);
    shell_fixture_stall(); complete_after_poll = 2;
    unsigned before = shell_fixture_hooks();
    read_eight_kib(2);                      /* pending services, even at unchanged tick */
    assert(complete_after_poll == 0 && shell_fixture_hooks() == before + 2);
    nvme_card_pull_read(0);

    shell_fixture_auto();
    nvme_card_pull_read(1); read_eight_kib(1);
    shell_fixture_fail_opcode(2);
    static uint8_t data[8192] __attribute__((aligned(4096)));
    before = shell_fixture_hooks();
    assert(blk_read(part, 16, data) == NVME_E_STATUS);
    assert(!nvme_dma_retired() && shell_fixture_hooks() == before + 1);
    nvme_card_pull_read(0);
    shell_fixture_destroy();
    puts("PASS ordinary completions, first poll, fast second, 1ms deadline, wrap, new window, repeated pending CQ, failed CQ");
    return 0;
}
