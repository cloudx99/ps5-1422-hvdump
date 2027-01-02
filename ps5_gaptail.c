/*
 * ps5_gaptail.c - PS5 14.10 HV-gap tail dumper (DMAP, read-only)
 * Copyright KernelKatio
 *
 * Proven-safe region only: gapscan_14.10 (2026-12-30, console 10.99.99.64)
 * showed kernel_copyout on dmap_base+0x64800000..0x6482BFFF succeeds
 * (11/11 chunks OK, 158138 nonzero bytes) while everything below
 * 0x64800000 EFAULTs. The 2M DMAP page exists because seg4 starts at
 * 0x6482C000 inside the same 2M page.
 *
 * This payload:
 *   1. prints dmap_base and a 4K-probe map across the gap (read-only,
 *      EFAULT-tolerant; same access pattern gapscan already ran twice)
 *   2. streams the raw 0x2C000 tail bytes to TCP 9997
 *
 * Wire format:
 *   text lines ... "RAW begin=0x64800000 len=0x2c000\n"
 *   0x2C000 raw bytes
 *   "RAWDONE nonzero=<n>\nEND\n"
 *
 * Run: send ELF to elfldr 9021, then read 9997 (run_gaptail.py).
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

/* gap: 0x64000000..0x6482C000; tail window proven readable */
#define GAP_START     0x0000000064000000ULL
#define TAIL_BASE     0x0000000064800000ULL
#define TAIL_SIZE     0x00000000002C000ULL
#define CHUNK         0x4000u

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

static unsigned long long find_dmap_base(void) {
    unsigned long proc = kernel_get_proc(0);
    unsigned long vmspace = 0;
    unsigned long pml4u = 0, cr3 = 0;

    if (!proc) return 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE,
                       &vmspace, sizeof(vmspace))) return 0;
    if (!vmspace) return 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20,
                       &pml4u, sizeof(pml4u))) return 0;
    if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28,
                       &cr3, sizeof(cr3))) return 0;
    if (!pml4u || !cr3 || pml4u < cr3) return 0;
    return (unsigned long long)(pml4u - cr3);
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
        printf("gaptail: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("gaptail: listen failed\n");
        close(fd);
        return -1;
    }
    printf("gaptail: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_host(DUMP_PORT);
    if (fd < 0) return 1;

    char line[256];
    send_str(fd, "gaptail v1 (read-only, proven window)\n");
    snprintf(line, sizeof(line), "pid=%d fw=0x%x uid=%d\n",
             (int)getpid(), (unsigned)kernel_get_fw_version(), (int)getuid());
    send_str(fd, line);

    unsigned long long dmap_base = find_dmap_base();
    if (!dmap_base) {
        send_str(fd, "FATAL dmap_base\n");
        close(fd);
        return 1;
    }
    snprintf(line, sizeof(line), "dmap_base=0x%llx\n",
             (unsigned long long)dmap_base);
    send_str(fd, line);

    /* 4K probe map across the gap - read-only, EFAULT-tolerant.
     * shortcut: read-only status map; the same access already ran twice
     * on two consoles without any fault escalation. */
    int ok = 0, fail = 0;
    for (uint64_t pa = GAP_START; pa < TAIL_BASE + TAIL_SIZE; pa += 0x200000ULL) {
        uint64_t v = 0;
        int rc = kernel_copyout((unsigned long)(dmap_base + pa), &v, 8);
        snprintf(line, sizeof(line), "PROBE pa=0x%llx rc=%s val=0x%llx\n",
                 (unsigned long long)pa, rc ? "EFAULT" : "OK",
                 (unsigned long long)v);
        send_str(fd, line);
        if (rc == 0) ok++; else fail++;
    }
    snprintf(line, sizeof(line), "probe ok=%d fail=%d\n", ok, fail);
    send_str(fd, line);

    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    if (!buf) {
        send_str(fd, "FATAL malloc\n");
        close(fd);
        return 1;
    }

    snprintf(line, sizeof(line),
             "RAW begin=0x%llx len=0x%llx\n",
             (unsigned long long)TAIL_BASE, (unsigned long long)TAIL_SIZE);
    send_str(fd, line);

    unsigned long long nonzero = 0, off = 0;
    int failed = 0;
    while (off < TAIL_SIZE) {
        size_t n = (TAIL_SIZE - off) > CHUNK ? CHUNK : (size_t)(TAIL_SIZE - off);
        int rc = kernel_copyout((unsigned long)(dmap_base + TAIL_BASE + off),
                                buf, (unsigned long)n);
        if (rc != 0) {
            snprintf(line, sizeof(line),
                     "FAIL off=0x%llx rc=%d\n",
                     (unsigned long long)off, rc);
            send_str(fd, line);
            failed = 1;
            break;
        }
        for (size_t i = 0; i < n; i++) if (buf[i]) nonzero++;
        if (send_all(fd, buf, n) != 0) { failed = 1; break; }
        off += n;
    }

    if (!failed) {
        snprintf(line, sizeof(line),
                 "RAWDONE off=0x%llx nonzero=%llu\nEND\n",
                 (unsigned long long)off, nonzero);
        send_str(fd, line);
    }

    free(buf);
    close(fd);
    printf("gaptail: done off=0x%llx nonzero=%llu failed=%d\n",
           (unsigned long long)off, nonzero, failed);
    return failed ? 1 : 0;
}
