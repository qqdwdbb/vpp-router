/* AArch64 CPU-only RX cost comparison. Private memory only, no device DMA.
 * Run on one pinned core. See docs/rk3588/rk3588-rx-buffer-reuse.md. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { SLOTS = 1024, STRIDE = 2560, AREA = 2048, BURST = 16, PASSES = 64 };
static _Alignas(128) unsigned char pool[2][SLOTS][STRIDE];
static unsigned line;
static volatile unsigned sink;

static inline void sync_range(unsigned char *p, unsigned len, int invalidate)
{
    for (unsigned i = 0; i < len; i += line) {
        if (invalidate)
            __asm__ volatile("dc civac, %0" :: "r"(p + i) : "memory");
        else
            __asm__ volatile("dc cvac, %0" :: "r"(p + i) : "memory");
    }
}

static inline void complete(void)
{
    __asm__ volatile("dsb sy" ::: "memory");
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static unsigned frequency(void)
{
    char path[128];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq",
             sched_getcpu());
    FILE *f = fopen(path, "r");
    unsigned khz = 0;
    if (f) {
        if (fscanf(f, "%u", &khz) != 1)
            khz = 0;
        fclose(f);
    }
    return khz;
}

/* In swap mode the two arrays alternate roles. In copy mode pool[0]
 * remains ring-private and never receives a CPU store after initial sync. */
static double measure(unsigned len, int copy)
{
    unsigned sum = 0;
    uint64_t start = 0;
    for (unsigned pass = 0; pass < PASSES + 4; pass++) {
        if (pass == 4)
            start = now_ns();
        unsigned bank = copy ? 0 : pass % 2;
        for (unsigned base = 0; base < SLOTS; base += BURST) {
            unsigned char (*src)[STRIDE] = &pool[bank][base];
            unsigned char (*dst)[STRIDE] = &pool[1 - bank][base];
            for (unsigned i = 0; i < BURST; i++)
                sync_range(src[i], len, 1);
            if (copy) {
                complete();
                for (unsigned i = 0; i < BURST; i++)
                    memcpy(dst[i], src[i], len);
                /* Conservative handback of the range just read. */
                for (unsigned i = 0; i < BURST; i++)
                    sync_range(src[i], len, 1);
            } else {
                for (unsigned i = 0; i < BURST; i++)
                    sync_range(dst[i], AREA, 1);
            }
            complete();
            /* Both paths read and modify the forwarded header, then clean TX. */
            unsigned char (*out)[STRIDE] = copy ? dst : src;
            for (unsigned i = 0; i < BURST; i++) {
                sum += out[i][0];
                out[i][20] ^= 1;
                sync_range(out[i], len, 0);
            }
            complete();
        }
    }
    uint64_t elapsed = now_ns() - start;
    sink = sum;
    return elapsed / (double)(SLOTS * PASSES);
}

int main(void)
{
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    line = 4u << ((ctr >> 16) & 15);
    if (line != 64)
        return 1;
    const unsigned lengths[] = {60, 64, 65, 124, 128, 129, 188, 192, 193, 252, 508, 1514};
    memset(pool, 0x5a, sizeof(pool));
    puts("rep,bytes,copy,start_khz,end_khz,ns");
    for (unsigned rep = 0; rep < 7; rep++) {
        for (unsigned j = 0; j < sizeof(lengths) / sizeof(lengths[0]); j++) {
            for (unsigned k = 0; k < 2; k++) {
                unsigned copy = (k + rep) % 2;
                for (unsigned i = 0; i < SLOTS; i++)
                    sync_range(pool[0][i], AREA, 1);
                complete();
                unsigned start = frequency();
                double ns = measure(lengths[j], copy);
                printf("%u,%u,%u,%u,%u,%.2f\n", rep, lengths[j], copy,
                       start, frequency(), ns);
            }
        }
    }
    return 0;
}
