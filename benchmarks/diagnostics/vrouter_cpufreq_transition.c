/* SPDX-License-Identifier: Apache-2.0 */
/* Measure a userspace-governor frequency request. The caller owns configuration,
 * voltage voting, tracing and recovery. No reads occur inside the timed write.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static void pause_ms(unsigned ms)
{
    struct timespec t = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000};
    while (nanosleep(&t, &t) && errno == EINTR) {}
}

static unsigned read_value(int fd)
{
    char buf[64];
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) { perror("pread"); exit(1); }
    buf[n] = 0;
    char *end;
    unsigned long value = strtoul(buf, &end, 10);
    if (end == buf || !value) { fprintf(stderr, "invalid attribute\n"); exit(1); }
    return value;
}

static int write_value(int fd, unsigned khz)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", khz);
    ssize_t written;
    do { written = pwrite(fd, buf, n, 0); } while (written < 0 && errno == EINTR);
    return written == n ? 0 : written < 0 ? errno : EIO;
}

static int attribute(const char *dir, const char *name, int flags)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(path)) { fprintf(stderr,"path too long\n"); exit(1); }
    int fd = open(path, flags | O_CLOEXEC);
    if (fd < 0) { perror(path); exit(1); }
    return fd;
}

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s policy-directory regulator-directory rounds [600000|1800000]\n", argv[0]);
        return 2;
    }
    char *end;
    unsigned long rounds = strtoul(argv[3], &end, 10);
    if (*end || rounds == 0 || rounds > 10000) return 2;
    unsigned long high = 1800000;
    if (argc == 5) {
        high = strtoul(argv[4], &end, 10);
        if (*end || (high != 600000 && high != 1800000)) return 2;
    }
    int set = attribute(argv[1], "scaling_setspeed", O_WRONLY);
    int current = attribute(argv[1], "cpuinfo_cur_freq", O_RDONLY);
    int voltage = attribute(argv[2], "voltage", O_RDONLY);
    puts("id,write_begin_ns,write_end_ns,before_khz,after_khz,before_uv,after_uv,error");
    for (unsigned i = 0; i < rounds; ++i) {
        int error = write_value(set, 408000);
        if (error) { fprintf(stderr,"set low: %s\n",strerror(error)); return 1; }
        pause_ms(100);
        unsigned before = read_value(current), before_uv = read_value(voltage);
        pause_ms(20); /* keep diagnostic reads outside the timed request */
        uint64_t begin = now_ns();
        error = write_value(set, (unsigned)high);
        uint64_t finish = now_ns();
        pause_ms(20);
        unsigned after = read_value(current), after_uv = read_value(voltage);
        printf("%u,%llu,%llu,%u,%u,%u,%u,%d\n", i,
               (unsigned long long)begin, (unsigned long long)finish,
               before, after, before_uv, after_uv, error);
        fflush(stdout);
        if (error) return 1;
    }
    close(set); close(current); close(voltage);
    return 0;
}
