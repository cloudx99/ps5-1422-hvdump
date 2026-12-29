/*
 * ps5_sigdump.c - PS5 14.22 hypervisor signature dumper
 *
 * Scans all DMAP-mapped physical segments for the exact 37-byte signature:
 *   "HyLonome: wrong magic\n\0HV loader...\n\0"
 *
 * For each hit, computes the assumed hypervisor image base:
 *   base = hit - 0xC25D
 * and dumps 0x73000 bytes from that base.
 *
 * Build: prospero-clang -O2 -o sigdump.elf ps5_sigdump.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <ps5/kernel.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

#define CHUNK_SIZE 0x4000
#define SIG_LEN 37
#define SIG_OFFSET 0xC25D
#define IMAGE_SIZE 0x73000

typedef struct {
    uint64_t start;
    uint64_t end;
    const char *name;
} region_t;

static const region_t regions[] = {
    { 0x000000040000ULL, 0x00000006c000ULL, "seg0" },
    { 0x000000100000ULL, 0x000001000000ULL, "seg1" },
    { 0x000001000000ULL, 0x000013a00000ULL, "seg2" },
    { 0x00001bc00000ULL, 0x00005ee24000ULL, "seg3" },
    { 0x000060c00000ULL, 0x000064000000ULL, "seg4" },
    { 0x00006482c000ULL, 0x000068000000ULL, "seg5" },
    { 0x00006ba00000ULL, 0x00007f9d0000ULL, "seg6" },
    { 0x00042d600000ULL, 0x000443600000ULL, "seg7" },
    { 0x00047f200000ULL, 0x00047f2e8000ULL, "seg8" },
};
#define NREGIONS (sizeof(regions) / sizeof(regions[0]))

static const unsigned char signature[SIG_LEN] = {
    0x48,0x79,0x4c,0x6f,0x6e,0x6f,0x6d,0x65,
    0x3a,0x20,0x77,0x72,0x6f,0x6e,0x67,0x20,
    0x6d,0x61,0x67,0x69,0x63,0x0a,0x00,0x48,
    0x56,0x20,0x6c,0x6f,0x61,0x64,0x65,0x72,
    0x2e,0x2e,0x2e,0x0a,0x00
};

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static void send_str(int fd, const char *s) {
    send_all(fd, s, strlen(s));
}

static int listen_host(uint16_t port) {
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("sigdump: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("sigdump: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("sigdump: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

static uint64_t find_dmap_base(void) {
    unsigned long proc = kernel_get_proc(0);
    if (!proc) return 0;

    unsigned long vmspace = 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE,
                       &vmspace, sizeof(vmspace))) return 0;
    if (!vmspace) return 0;

    unsigned long pml4u = 0, cr3 = 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20,
                       &pml4u, sizeof(pml4u))) return 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28,
                       &cr3, sizeof(cr3))) return 0;
    if (!pml4u || !cr3 || pml4u < cr3) return 0;

    return (uint64_t)(pml4u - cr3);
}

static int find_sig(const unsigned char *buf, size_t len) {
    if (len < SIG_LEN) return -1;
    for (size_t i = 0; i + SIG_LEN <= len; i++) {
        if (memcmp(buf + i, signature, SIG_LEN) == 0) return (int)i;
    }
    return -1;
}

static int dump_image(int fd, uint64_t dmap_base, uint64_t base,
                      unsigned char *buf) {
    char line[256];
    snprintf(line, sizeof(line),
             "DUMP base=0x%llx size=0x%x\n",
             (unsigned long long)base,
             IMAGE_SIZE);
    send_str(fd, line);

    for (uint64_t off = 0; off < IMAGE_SIZE; off += CHUNK_SIZE) {
        size_t n = (IMAGE_SIZE - off) > CHUNK_SIZE ? CHUNK_SIZE : (size_t)(IMAGE_SIZE - off);
        uint64_t kaddr = dmap_base + base + off;
        int rc = kernel_copyout((unsigned long)kaddr, buf, n);
        if (rc != 0) {
            snprintf(line, sizeof(line),
                     "FAIL off=0x%llx kaddr=0x%llx rc=%d\n",
                     (unsigned long long)off,
                     (unsigned long long)kaddr,
                     rc);
            send_str(fd, line);
            return -1;
        }
        if (send_all(fd, buf, n) != 0) return -1;
    }
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "sigdump v1\n");

    uint64_t dmap_base = find_dmap_base();
    char line[256];
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\n");
        close(fd);
        return 1;
    }

    unsigned char *chunk = (unsigned char *)malloc(CHUNK_SIZE);
    unsigned char *window = (unsigned char *)malloc(CHUNK_SIZE + SIG_LEN - 1);
    if (!chunk || !window) {
        send_str(fd, "FATAL malloc\n");
        close(fd);
        return 1;
    }

    int hits = 0;
    for (size_t r = 0; r < NREGIONS; r++) {
        const region_t *reg = &regions[r];
        snprintf(line, sizeof(line),
                 "REGION %s 0x%llx-0x%llx\n",
                 reg->name,
                 (unsigned long long)reg->start,
                 (unsigned long long)reg->end);
        send_str(fd, line);

        size_t tail_len = 0;
        uint64_t remaining = reg->end - reg->start;
        uint64_t off = 0;

        while (remaining > 0) {
            size_t n = remaining > CHUNK_SIZE ? CHUNK_SIZE : (size_t)remaining;
            uint64_t phys = reg->start + off;
            uint64_t kaddr = dmap_base + phys;

            int rc = kernel_copyout((unsigned long)kaddr, chunk, n);
            if (rc != 0) {
                off += n;
                remaining -= n;
                tail_len = 0;
                continue;
            }

            if (tail_len > 0) {
                memcpy(window, chunk - tail_len, tail_len);
            }
            memcpy(window + tail_len, chunk, n);

            int idx = find_sig(window, tail_len + n);
            if (idx >= 0) {
                uint64_t hit_phys = phys - tail_len + (uint64_t)idx;
                uint64_t base = hit_phys - SIG_OFFSET;
                hits++;
                snprintf(line, sizeof(line),
                         "HIT %s phys=0x%llx base=0x%llx\n",
                         reg->name,
                         (unsigned long long)hit_phys,
                         (unsigned long long)base);
                send_str(fd, line);

                if (base >= reg->start && base + IMAGE_SIZE <= reg->end) {
                    dump_image(fd, dmap_base, base, chunk);
                } else {
                    send_str(fd, "SKIP out_of_range\n");
                }
            }

            if (n >= SIG_LEN - 1) {
                tail_len = SIG_LEN - 1;
                memmove(chunk, chunk + n - tail_len, tail_len);
            } else {
                tail_len = 0;
            }

            off += n;
            remaining -= n;
        }
    }

    snprintf(line, sizeof(line), "hits=%d\n", hits);
    send_str(fd, line);
    send_str(fd, "END\n");
    free(chunk);
    free(window);
    close(fd);
    return 0;
}
