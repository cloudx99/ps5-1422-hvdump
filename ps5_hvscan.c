/*
 * ps5_hvscan.c - PS5 14.22 hypervisor signature scanner
 *
 * Scans the DMAP-mapped physical memory segments for the unique hypervisor
 * string "HyLonome" (from hypervisor_14.22.elf) and reports all hits.
 *
 * Build: prospero-clang -O2 -o hvscan.elf ps5_hvscan.c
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

#define PAGE_SIZE 0x1000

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

static const char needle1[] = "HyLonome";
static const char needle2[] = "HV loader";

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
        printf("hvscan: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("hvscan: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("hvscan: listening on 0.0.0.0:%u\n", port);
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

static int find_needle(const unsigned char *buf, size_t len,
                       const char *needle, size_t needle_len) {
    if (len < needle_len) return -1;
    for (size_t i = 0; i + needle_len <= len; i++) {
        if (memcmp(buf + i, needle, needle_len) == 0) return (int)i;
    }
    return -1;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    send_str(fd, "hvscan v1\n");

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

    unsigned char *buf = (unsigned char *)malloc(PAGE_SIZE);
    if (!buf) {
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

        uint64_t pages = (reg->end - reg->start) / PAGE_SIZE;
        for (uint64_t i = 0; i < pages; i++) {
            uint64_t phys = reg->start + i * PAGE_SIZE;
            uint64_t kaddr = dmap_base + phys;
            int rc = kernel_copyout((unsigned long)kaddr, buf, PAGE_SIZE);
            if (rc != 0) continue;

            int off1 = find_needle(buf, PAGE_SIZE, needle1, sizeof(needle1) - 1);
            int off2 = find_needle(buf, PAGE_SIZE, needle2, sizeof(needle2) - 1);
            if (off1 >= 0 || off2 >= 0) {
                hits++;
                snprintf(line, sizeof(line),
                         "HIT %s phys=0x%llx off1=%d off2=%d\n",
                         reg->name,
                         (unsigned long long)phys,
                         off1, off2);
                send_str(fd, line);
            }
        }
    }

    snprintf(line, sizeof(line), "hits=%d\n", hits);
    send_str(fd, line);
    send_str(fd, "END\n");
    free(buf);
    close(fd);
    return 0;
}
